using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using Shenasname.Infrastructure.Persistence;

namespace Shenasname.Web;

/// <summary>
/// Design-time factory used by `dotnet ef migrations` to model the Production SQL Server schema
/// without requiring a live database connection.
/// </summary>
public sealed class DesignTimeDbContextFactory : IDesignTimeDbContextFactory<ShenasnameDbContext>
{
    public ShenasnameDbContext CreateDbContext(string[] args)
    {
        var options = new DbContextOptionsBuilder<ShenasnameDbContext>()
            .UseSqlServer("Server=(local);Database=ShenasnameDesignTime;Integrated Security=True;Encrypt=True;TrustServerCertificate=True")
            .Options;
        return new ShenasnameDbContext(options);
    }
}
