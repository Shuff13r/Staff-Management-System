namespace UserApplication.Models
{
    public class UserWorkspaceViewModel
    {
        public User User { get; set; } = new User();
        public List<CompanyTask> Tasks { get; set; } = new List<CompanyTask>();
    }
}
