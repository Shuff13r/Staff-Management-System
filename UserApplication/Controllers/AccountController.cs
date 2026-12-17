using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using System.Security.Claims;
using UserApplication.Models;

namespace UserApplication.Controllers
{
    public class AccountController : Controller
    {
        private readonly ApplicationDbContext _context;
        private readonly IPasswordHasher<User> _passwordHasher;
        private readonly IConfiguration _configuration;

        public AccountController(
            ApplicationDbContext context,
            IPasswordHasher<User> passwordHasher,
            IConfiguration configuration)
        {
            _context = context;
            _passwordHasher = passwordHasher;
            _configuration = configuration;
        }

        [HttpGet]
        public IActionResult Login(bool adminOnly = false)
        {
            ViewBag.AdminOnly = adminOnly;
            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Login(string email, string password, bool requireAdmin = false)
        {
            ViewBag.AdminOnly = requireAdmin;

            if (string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(password))
            {
                ViewBag.Error = "Please enter both email and password.";
                return View();
            }

            string cleanEmail = email.Trim().ToLower();
            var user = await _context.Users
                .FirstOrDefaultAsync(u => u.Email.ToLower() == cleanEmail);

            if (user == null || !VerifyAndUpgradePassword(user, password))
            {
                ViewBag.Error = "Invalid email or password.";
                return View();
            }

            string normalizedRole = string.Equals(user.Role?.Trim(), "Admin", StringComparison.OrdinalIgnoreCase)
                ? "Admin"
                : "Employee";

            if (string.IsNullOrWhiteSpace(user.Role) || user.Role != normalizedRole)
            {
                user.Role = normalizedRole;
            }

            await _context.SaveChangesAsync();

            if (requireAdmin && normalizedRole != "Admin")
            {
                ViewBag.Error = "This account does not have Admin privileges.";
                return View();
            }

            await SignInUserAsync(user, normalizedRole);

            TempData["SuccessMessage"] = $"Signed in as {user.Name} ({normalizedRole}).";
            return RedirectToAction("Index", "Users");
        }

        [HttpGet]
        public async Task<IActionResult> Register()
        {
            ViewBag.IsFirstAccount = !await _context.Users.AnyAsync(u => u.Role == "Admin");
            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Register(
            string name,
            string email,
            string password,
            string confirmPassword,
            string? adminInviteCode)
        {
            bool hasAnyAdmin = await _context.Users.AnyAsync(u => u.Role == "Admin");
            ViewBag.IsFirstAccount = !hasAnyAdmin;

            if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(password))
            {
                ViewBag.Error = "Name, email, and password are required.";
                return View();
            }

            string? passwordError = ValidatePasswordStrength(password);
            if (passwordError != null)
            {
                ViewBag.Error = passwordError;
                return View();
            }

            if (password != confirmPassword)
            {
                ViewBag.Error = "Passwords do not match.";
                return View();
            }

            string cleanEmail = email.Trim().ToLower();
            bool emailExists = await _context.Users.AnyAsync(u => u.Email.ToLower() == cleanEmail);
            if (emailExists)
            {
                ViewBag.Error = "An account with this email already exists.";
                return View();
            }

            string? configuredCode = _configuration["RegistrationSettings:AdminInviteCode"];
            bool hasValidInviteCode = false;

            if (!string.IsNullOrWhiteSpace(adminInviteCode))
            {
                if (!string.IsNullOrWhiteSpace(configuredCode) &&
                    string.Equals(adminInviteCode.Trim(), configuredCode, StringComparison.Ordinal))
                {
                    hasValidInviteCode = true;
                }
                else
                {
                    ViewBag.Error = "Invalid Admin invite code. Leave the field blank to register as an Employee.";
                    return View();
                }
            }

            string assignedRole = (!hasAnyAdmin || hasValidInviteCode) ? "Admin" : "Employee";

            var newUser = new User
            {
                Id = Guid.NewGuid().ToString(),
                Name = name.Trim(),
                Email = email.Trim(),
                Role = assignedRole
            };

            newUser.Password = _passwordHasher.HashPassword(newUser, password);

            _context.Users.Add(newUser);
            await _context.SaveChangesAsync();

            await SignInUserAsync(newUser, assignedRole);

            TempData["SuccessMessage"] = $"Account created for {newUser.Name} ({assignedRole}).";
            return RedirectToAction("Index", "Users");
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Logout()
        {
            await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            return RedirectToAction(nameof(Login));
        }

        private bool VerifyAndUpgradePassword(User user, string providedPassword)
        {
            if (string.IsNullOrEmpty(user.Password))
            {
                return false;
            }

            try
            {
                var result = _passwordHasher.VerifyHashedPassword(user, user.Password, providedPassword);
                if (result == PasswordVerificationResult.Success)
                {
                    return true;
                }
                if (result == PasswordVerificationResult.SuccessRehashNeeded)
                {
                    user.Password = _passwordHasher.HashPassword(user, providedPassword);
                    return true;
                }
            }
            catch (FormatException)
            {
                // Not a Base64 hash; check legacy plain-text below
            }

            if (user.Password == providedPassword)
            {
                user.Password = _passwordHasher.HashPassword(user, providedPassword);
                return true;
            }

            return false;
        }

        private string? ValidatePasswordStrength(string password)
        {
            if (string.IsNullOrWhiteSpace(password) || password.Length < 8)
            {
                return "Password must be at least 8 characters long.";
            }

            if (!password.Any(char.IsUpper))
            {
                return "Password must contain at least one uppercase letter.";
            }

            if (!password.Any(char.IsLower))
            {
                return "Password must contain at least one lowercase letter.";
            }

            if (!password.Any(char.IsDigit))
            {
                return "Password must contain at least one number.";
            }

            if (!password.Any(c => !char.IsLetterOrDigit(c)))
            {
                return "Password must contain at least one special character (e.g., !@#$%^&*).";
            }

            return null;
        }

        private async Task SignInUserAsync(User user, string role)
        {
            var claims = new List<Claim>
            {
                new Claim(ClaimTypes.NameIdentifier, user.Id),
                new Claim(ClaimTypes.Name, user.Name),
                new Claim(ClaimTypes.Email, user.Email),
                new Claim(ClaimTypes.Role, role)
            };

            var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
            await HttpContext.SignInAsync(
                CookieAuthenticationDefaults.AuthenticationScheme,
                new ClaimsPrincipal(identity));
        }


    }
}
