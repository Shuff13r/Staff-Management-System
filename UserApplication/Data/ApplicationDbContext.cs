using Microsoft.EntityFrameworkCore;

namespace UserApplication.Models
{
    public class ApplicationDbContext : DbContext
    {
        public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options)
        : base(options)
        {
        }

        public DbSet<User> Users => Set<User>();
        public DbSet<CompanyTask> CompanyTasks => Set<CompanyTask>();

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);

            modelBuilder.Entity<User>(entity =>
            {
                entity.Property(u => u.Role)
                .IsRequired()
                .HasMaxLength(32)
                .HasDefaultValue("Employee");
            });
        }
    }
}

