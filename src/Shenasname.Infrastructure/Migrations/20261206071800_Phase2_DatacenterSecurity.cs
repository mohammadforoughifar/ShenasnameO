using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Shenasname.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class Phase2_DatacenterSecurity : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "Is64BitCounter",
                table: "SophosInterfaceSnapshots",
                type: "bit",
                nullable: false,
                defaultValue: false);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "Is64BitCounter",
                table: "SophosInterfaceSnapshots");
        }
    }
}
