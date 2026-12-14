using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using UserApplication.Models;

namespace UserApplication.Controllers
{
    [Authorize]
    public class UsersController : Controller
    {
        private readonly ApplicationDbContext _context;
        private readonly IPasswordHasher<User> _passwordHasher;

        public UsersController(ApplicationDbContext context, IPasswordHasher<User> passwordHasher)
        {
            _context = context;
            _passwordHasher = passwordHasher;
        }

        private string? CurrentUserId => User.FindFirstValue(ClaimTypes.NameIdentifier);
        private bool IsAdmin => User.IsInRole("Admin");

        // GET: /Users
        public async Task<IActionResult> Index(string? searchQuery)
        {
            var userId = CurrentUserId;
            if (string.IsNullOrWhiteSpace(userId))
            {
                return RedirectToAction("Login", "Account");
            }

            ViewBag.IsAdmin = IsAdmin;
            ViewBag.CurrentUserId = userId;
            ViewBag.SearchQuery = searchQuery;

            if (IsAdmin)
            {
                var query = _context.Users.AsQueryable();

                if (!string.IsNullOrWhiteSpace(searchQuery))
                {
                    string term = searchQuery.Trim().ToLower();
                    query = query.Where(u =>
                    u.Name.ToLower().Contains(term) ||
                    u.Email.ToLower().Contains(term) ||
                    u.Role.ToLower().Contains(term));
                }

                var filteredUsers = await query.OrderBy(u => u.Name).ToListAsync();
                return View(filteredUsers);
            }

            // Employees only see their own record
            var ownRecord = await _context.Users
            .Where(u => u.Id == userId)
            .ToListAsync();

            return View(ownRecord);
        }

        // GET: /Users/Details/{id}
        public async Task<IActionResult> Details(string id)
        {
            if (string.IsNullOrWhiteSpace(id))
            {
                return NotFound();
            }

            if (!IsAdmin && id != CurrentUserId)
            {
                TempData["ErrorMessage"] = "You can only open your own workspace.";
                return RedirectToAction(nameof(Index));
            }

            var user = await _context.Users.FirstOrDefaultAsync(u => u.Id == id);
            if (user == null)
            {
                return NotFound();
            }

            var tasks = await _context.CompanyTasks
            .Where(t => t.UserId == id)
            .OrderBy(t => t.Status == "Completed")
            .ThenBy(t => t.DueDate)
            .ToListAsync();

            ViewBag.IsAdmin = IsAdmin;

            var viewModel = new UserWorkspaceViewModel
            {
                User = user,
                Tasks = tasks
            };

            return View(viewModel);
        }

        // GET: /Users/Create (Admin only)
        public IActionResult Create()
        {
            if (!IsAdmin)
            {
                TempData["ErrorMessage"] = "Only Admins can create new user accounts.";
                return RedirectToAction(nameof(Index));
            }

            return View(new User { Role = "Employee" });
        }

        // POST: /Users/Create (Admin only)
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Create(User user)
        {
            if (!IsAdmin)
            {
                TempData["ErrorMessage"] = "Only Admins can create new user accounts.";
                return RedirectToAction(nameof(Index));
            }

            ModelState.Remove(nameof(user.Id));
            ModelState.Remove(nameof(user.Role));

            if (!ModelState.IsValid)
            {
                return View(user);
            }

            string cleanEmail = user.Email.Trim();
            bool emailExists = await _context.Users.AnyAsync(u => u.Email == cleanEmail);
            if (emailExists)
            {
                ModelState.AddModelError(nameof(user.Email), "A user with this email already exists.");
                return View(user);
            }

            user.Id = Guid.NewGuid().ToString();
            user.Name = user.Name.Trim();
            user.Email = cleanEmail;
            user.Role = string.Equals(user.Role, "Admin", StringComparison.OrdinalIgnoreCase)
            ? "Admin"
            : "Employee";
            user.Password = _passwordHasher.HashPassword(user, user.Password);

            _context.Users.Add(user);
            await _context.SaveChangesAsync();

            TempData["SuccessMessage"] = "User created successfully.";
            return RedirectToAction(nameof(Index));
        }

        // GET: /Users/Edit/{id} (Admin only, for other employees)
        public async Task<IActionResult> Edit(string id)
        {
            if (!IsAdmin)
            {
                TempData["ErrorMessage"] = "Edit access is available only to Admins.";
                return RedirectToAction(nameof(Index));
            }

            if (string.IsNullOrWhiteSpace(id))
            {
                return NotFound();
            }

            if (id == CurrentUserId)
            {
                TempData["ErrorMessage"] = "Admins cannot edit their own account from the directory.";
                return RedirectToAction(nameof(Index));
            }

            var user = await _context.Users.FindAsync(id);
            if (user == null)
            {
                return NotFound();
            }

            // Clear password hash before passing model to form
            user.Password = string.Empty;
            return View(user);
        }

        // POST: /Users/Edit/{id} (Admin only, for other employees)
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Edit(string id, User user)
        {
            if (!IsAdmin)
            {
                TempData["ErrorMessage"] = "Edit access is available only to Admins.";
                return RedirectToAction(nameof(Index));
            }

            if (id != user.Id)
            {
                return NotFound();
            }

            if (id == CurrentUserId)
            {
                TempData["ErrorMessage"] = "Admins cannot edit their own account from the directory.";
                return RedirectToAction(nameof(Index));
            }

            // Optional password on edit & server-side role preservation/normalization
            ModelState.Remove(nameof(user.Password));
            ModelState.Remove(nameof(user.Role));

            if (!ModelState.IsValid)
            {
                return View(user);
            }

            var existing = await _context.Users.FirstOrDefaultAsync(u => u.Id == id);
            if (existing == null)
            {
                return NotFound();
            }

            existing.Name = user.Name.Trim();
            existing.Email = user.Email.Trim();

            if (!string.IsNullOrWhiteSpace(user.Role))
            {
                existing.Role = string.Equals(user.Role, "Admin", StringComparison.OrdinalIgnoreCase)
                ? "Admin"
                : "Employee";
            }

            if (!string.IsNullOrWhiteSpace(user.Password))
            {
                existing.Password = _passwordHasher.HashPassword(existing, user.Password);
            }

            await _context.SaveChangesAsync();
            TempData["SuccessMessage"] = "Employee record updated.";
            return RedirectToAction(nameof(Index));
        }

        // GET: /Users/Delete/{id}
        public async Task<IActionResult> Delete(string id)
        {
            if (string.IsNullOrWhiteSpace(id))
            {
                return NotFound();
            }

            // Employees can only delete their own record
            if (!IsAdmin && id != CurrentUserId)
            {
                TempData["ErrorMessage"] = "You can only delete your own account.";
                return RedirectToAction(nameof(Index));
            }

            // Admin cannot delete their own active record
            if (IsAdmin && id == CurrentUserId)
            {
                TempData["ErrorMessage"] = "You cannot delete the Admin account you are currently logged in with.";
                return RedirectToAction(nameof(Index));
            }

            var user = await _context.Users.FirstOrDefaultAsync(u => u.Id == id);
            if (user == null)
            {
                return NotFound();
            }

            return View(user);
        }

        // POST: /Users/Delete/{id}
        [HttpPost, ActionName("Delete")]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> DeleteConfirmed(string id)
        {
            if (string.IsNullOrWhiteSpace(id))
            {
                return NotFound();
            }

            if (!IsAdmin && id != CurrentUserId)
            {
                TempData["ErrorMessage"] = "You can only delete your own account.";
                return RedirectToAction(nameof(Index));
            }

            if (IsAdmin && id == CurrentUserId)
            {
                TempData["ErrorMessage"] = "You cannot delete your active Admin account.";
                return RedirectToAction(nameof(Index));
            }

            var user = await _context.Users.FirstOrDefaultAsync(u => u.Id == id);
            if (user == null)
            {
                return RedirectToAction(nameof(Index));
            }

            if (string.Equals(user.Role, "Admin", StringComparison.OrdinalIgnoreCase))
            {
                int adminCount = await _context.Users.CountAsync(u => u.Role == "Admin");
                if (adminCount <= 1)
                {
                    TempData["ErrorMessage"] = "At least one Admin account must remain in the system.";
                    return RedirectToAction(nameof(Index));
                }
            }

            bool deletingSelf = id == CurrentUserId;

            var relatedTasks = _context.CompanyTasks.Where(t => t.UserId == id);
            _context.CompanyTasks.RemoveRange(relatedTasks);
            _context.Users.Remove(user);
            await _context.SaveChangesAsync();

            if (deletingSelf)
            {
                await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
                return RedirectToAction("Login", "Account");
            }

            TempData["SuccessMessage"] = "Record deleted.";
            return RedirectToAction(nameof(Index));
        }

        // POST: /Users/AssignTask
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> AssignTask(string userId, string title, string department, string priority, DateTime? dueDate)
        {
            if (string.IsNullOrWhiteSpace(userId))
            {
                return NotFound();
            }

            if (!IsAdmin && userId != CurrentUserId)
            {
                TempData["ErrorMessage"] = "You can only manage tasks in your own workspace.";
                return RedirectToAction(nameof(Index));
            }

            if (string.IsNullOrWhiteSpace(title))
            {
                TempData["ErrorMessage"] = "Task title is required.";
                return RedirectToAction(nameof(Details), new { id = userId });
            }

            var task = new CompanyTask
            {
                Id = Guid.NewGuid().ToString(),
                UserId = userId,
                Title = title.Trim(),
                Department = string.IsNullOrWhiteSpace(department) ? "Operations" : department,
                Priority = string.IsNullOrWhiteSpace(priority) ? "Medium" : priority,
                Status = "Pending",
                DueDate = dueDate ?? DateTime.Today.AddDays(7)
            };

            _context.CompanyTasks.Add(task);
            await _context.SaveChangesAsync();

            TempData["SuccessMessage"] = "Task assigned.";
            return RedirectToAction(nameof(Details), new { id = userId });
        }

        // POST: /Users/UpdateTaskStatus
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> UpdateTaskStatus(string taskId, string userId, string status)
        {
            if (!IsAdmin && userId != CurrentUserId)
            {
                TempData["ErrorMessage"] = "You can only update tasks in your own workspace.";
                return RedirectToAction(nameof(Index));
            }

            string[] allowedStatuses = { "Pending", "In Progress", "Completed" };
            string safeStatus = allowedStatuses.Contains(status) ? status : "Pending";

            var task = await _context.CompanyTasks.FirstOrDefaultAsync(t => t.Id == taskId);
            if (task != null)
            {
                task.Status = safeStatus;
                await _context.SaveChangesAsync();
                TempData["SuccessMessage"] = $"Task marked as {safeStatus}.";
            }

            return RedirectToAction(nameof(Details), new { id = userId });
        }

        // POST: /Users/DeleteTask
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> DeleteTask(string taskId, string userId)
        {
            if (!IsAdmin && userId != CurrentUserId)
            {
                TempData["ErrorMessage"] = "You can only remove tasks in your own workspace.";
                return RedirectToAction(nameof(Index));
            }

            var task = await _context.CompanyTasks.FirstOrDefaultAsync(t => t.Id == taskId);
            if (task != null)
            {
                _context.CompanyTasks.Remove(task);
                await _context.SaveChangesAsync();
                TempData["SuccessMessage"] = "Task removed.";
            }

            return RedirectToAction(nameof(Details), new { id = userId });
        }
    }
}
