using System.ComponentModel.DataAnnotations;

namespace UserApplication.Models
{
    public class CompanyTask
    {
        public string Id { get; set; } = Guid.NewGuid().ToString();

        [Required]
        public string UserId { get; set; } = string.Empty;

        [Required]
        [StringLength(120)]
        public string Title { get; set; } = string.Empty;

        [Required]
        public string Department { get; set; } = "Operations";

        [Required]
        public string Priority { get; set; } = "Medium"; // Low, Medium, High

        [Required]
        public string Status { get; set; } = "Pending"; // Pending, In Progress, Completed

        public DateTime DueDate { get; set; } = DateTime.Today.AddDays(7);

        public User? User { get; set; }
    }
}

