using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Shenasname.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class InitialCreate : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "AppUsers",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Username = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: false),
                    DisplayName = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: false),
                    Department = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    Email = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: true),
                    IsSuperAdmin = table.Column<bool>(type: "bit", nullable: false),
                    IsActive = table.Column<bool>(type: "bit", nullable: false),
                    Source = table.Column<string>(type: "nvarchar(16)", maxLength: 16, nullable: false),
                    PasswordHash = table.Column<string>(type: "nvarchar(512)", maxLength: 512, nullable: true),
                    CreatedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false),
                    LastLoginAtUtc = table.Column<DateTime>(type: "datetime2", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AppUsers", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "Computers",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    MachineName = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false),
                    IPv4Address = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: true),
                    MacAddress = table.Column<string>(type: "nvarchar(17)", maxLength: 17, nullable: true),
                    WifiIPv4Address = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: true),
                    AllIpAddresses = table.Column<string>(type: "nvarchar(256)", maxLength: 256, nullable: true),
                    IsDhcp = table.Column<bool>(type: "bit", nullable: false),
                    Domain = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: true),
                    CurrentUser = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: true),
                    PersonnelCode = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: true),
                    PersonnelFullName = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    DepartmentName = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    OperatingSystem = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    Manufacturer = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: true),
                    Model = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: true),
                    MotherboardManufacturer = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: true),
                    MotherboardProduct = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: true),
                    MotherboardSerial = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: true),
                    BiosVersion = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true),
                    CpuName = table.Column<string>(type: "nvarchar(160)", maxLength: 160, nullable: true),
                    CpuCores = table.Column<int>(type: "int", nullable: false),
                    TotalRamGB = table.Column<int>(type: "int", nullable: false),
                    LastSeenAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false),
                    CreatedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Computers", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "CredentialAuditLogs",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    CredentialId = table.Column<int>(type: "int", nullable: true),
                    CredentialTitle = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: false),
                    Action = table.Column<string>(type: "nvarchar(24)", maxLength: 24, nullable: false),
                    Username = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: false),
                    IpAddress = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: true),
                    TimestampUtc = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_CredentialAuditLogs", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "EntityAuditLogs",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    TableName = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: false),
                    RecordId = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false),
                    Action = table.Column<string>(type: "nvarchar(16)", maxLength: 16, nullable: false),
                    Username = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: false),
                    IpAddress = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: true),
                    OldValuesJson = table.Column<string>(type: "nvarchar(max)", nullable: true),
                    NewValuesJson = table.Column<string>(type: "nvarchar(max)", nullable: true),
                    TimestampUtc = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_EntityAuditLogs", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "HardwareAlerts",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    SourceComputerId = table.Column<int>(type: "int", nullable: true),
                    TargetComputerId = table.Column<int>(type: "int", nullable: true),
                    SourceMachineName = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true),
                    TargetMachineName = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true),
                    ComponentType = table.Column<string>(type: "nvarchar(40)", maxLength: 40, nullable: false),
                    ComponentDisplayName = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: false),
                    ComponentSignature = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: false),
                    MovementType = table.Column<string>(type: "nvarchar(20)", maxLength: 20, nullable: false),
                    Status = table.Column<string>(type: "nvarchar(20)", maxLength: 20, nullable: false),
                    DetectedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false),
                    ReviewedBy = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: true),
                    ReviewedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: true),
                    ReviewNotes = table.Column<string>(type: "nvarchar(500)", maxLength: 500, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_HardwareAlerts", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "LicenseItems",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Title = table.Column<string>(type: "nvarchar(160)", maxLength: 160, nullable: false),
                    Category = table.Column<string>(type: "nvarchar(60)", maxLength: 60, nullable: false),
                    AssignedTo = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: true),
                    IsPerpetual = table.Column<bool>(type: "bit", nullable: false),
                    ExpirationDateUtc = table.Column<DateTime>(type: "datetime2", nullable: true),
                    AlertDaysBefore = table.Column<int>(type: "int", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_LicenseItems", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "UserAccessLogs",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Username = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: false),
                    FullName = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: true),
                    ActionType = table.Column<string>(type: "nvarchar(32)", maxLength: 32, nullable: false),
                    IpAddress = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: true),
                    UserAgent = table.Column<string>(type: "nvarchar(512)", maxLength: 512, nullable: true),
                    TimestampUtc = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_UserAccessLogs", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "VaultCredentials",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Title = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: false),
                    Category = table.Column<string>(type: "nvarchar(40)", maxLength: 40, nullable: false),
                    HostOrIp = table.Column<string>(type: "nvarchar(253)", maxLength: 253, nullable: true),
                    Port = table.Column<int>(type: "int", nullable: true),
                    Protocol = table.Column<string>(type: "nvarchar(30)", maxLength: 30, nullable: true),
                    Username = table.Column<string>(type: "nvarchar(160)", maxLength: 160, nullable: false),
                    EncryptedPassword = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    NonceBase64 = table.Column<string>(type: "nvarchar(32)", maxLength: 32, nullable: false),
                    AuthTagBase64 = table.Column<string>(type: "nvarchar(32)", maxLength: 32, nullable: false),
                    KeyVersion = table.Column<int>(type: "int", nullable: false),
                    Location = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: true),
                    Notes = table.Column<string>(type: "nvarchar(1000)", maxLength: 1000, nullable: true),
                    LastPasswordChangedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false),
                    CreatedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false),
                    UpdatedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: true),
                    CreatedBy = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_VaultCredentials", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "AppUserPermissions",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    AppUserId = table.Column<int>(type: "int", nullable: false),
                    PermissionKey = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AppUserPermissions", x => x.Id);
                    table.ForeignKey(
                        name: "FK_AppUserPermissions_AppUsers_AppUserId",
                        column: x => x.AppUserId,
                        principalTable: "AppUsers",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "ComputerAuditEntries",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    ComputerId = table.Column<int>(type: "int", nullable: false),
                    Category = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false),
                    Title = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: false),
                    FieldOrComponent = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: true),
                    OldValue = table.Column<string>(type: "nvarchar(500)", maxLength: 500, nullable: true),
                    NewValue = table.Column<string>(type: "nvarchar(500)", maxLength: 500, nullable: true),
                    PerformedBy = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: false),
                    PerformedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ComputerAuditEntries", x => x.Id);
                    table.ForeignKey(
                        name: "FK_ComputerAuditEntries_Computers_ComputerId",
                        column: x => x.ComputerId,
                        principalTable: "Computers",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "ComputerSecurityStatuses",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    ComputerId = table.Column<int>(type: "int", nullable: false),
                    AntivirusEnabled = table.Column<bool>(type: "bit", nullable: false),
                    AntivirusName = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: true),
                    AntivirusUpToDate = table.Column<bool>(type: "bit", nullable: false),
                    FirewallEnabled = table.Column<bool>(type: "bit", nullable: false),
                    UacEnabled = table.Column<bool>(type: "bit", nullable: false),
                    BitLockerEnabled = table.Column<bool>(type: "bit", nullable: false),
                    TpmEnabled = table.Column<bool>(type: "bit", nullable: false),
                    SmbV1Enabled = table.Column<bool>(type: "bit", nullable: false),
                    GuestAccountEnabled = table.Column<bool>(type: "bit", nullable: false),
                    VpnAdapterDetected = table.Column<bool>(type: "bit", nullable: false),
                    LastHotFixDate = table.Column<string>(type: "nvarchar(32)", maxLength: 32, nullable: true),
                    Score = table.Column<int>(type: "int", nullable: false),
                    EvaluatedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ComputerSecurityStatuses", x => x.Id);
                    table.ForeignKey(
                        name: "FK_ComputerSecurityStatuses_Computers_ComputerId",
                        column: x => x.ComputerId,
                        principalTable: "Computers",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "Disks",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Model = table.Column<string>(type: "nvarchar(160)", maxLength: 160, nullable: false),
                    InterfaceType = table.Column<string>(type: "nvarchar(32)", maxLength: 32, nullable: true),
                    SizeGB = table.Column<int>(type: "int", nullable: false),
                    SerialNumber = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: true),
                    HealthPercent = table.Column<int>(type: "int", nullable: true),
                    TemperatureC = table.Column<int>(type: "int", nullable: true),
                    SmartStatus = table.Column<string>(type: "nvarchar(32)", maxLength: 32, nullable: false),
                    FreePercent = table.Column<int>(type: "int", nullable: true),
                    IsSsd = table.Column<bool>(type: "bit", nullable: false),
                    ComputerId = table.Column<int>(type: "int", nullable: false),
                    Signature = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Disks", x => x.Id);
                    table.ForeignKey(
                        name: "FK_Disks_Computers_ComputerId",
                        column: x => x.ComputerId,
                        principalTable: "Computers",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "Gpus",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Name = table.Column<string>(type: "nvarchar(160)", maxLength: 160, nullable: false),
                    DriverVersion = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true),
                    VideoMemoryGB = table.Column<int>(type: "int", nullable: true),
                    Status = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true),
                    ComputerId = table.Column<int>(type: "int", nullable: false),
                    Signature = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Gpus", x => x.Id);
                    table.ForeignKey(
                        name: "FK_Gpus_Computers_ComputerId",
                        column: x => x.ComputerId,
                        principalTable: "Computers",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "InstalledSoftwares",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    ComputerId = table.Column<int>(type: "int", nullable: false),
                    Name = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: false),
                    Version = table.Column<string>(type: "nvarchar(80)", maxLength: 80, nullable: true),
                    Publisher = table.Column<string>(type: "nvarchar(160)", maxLength: 160, nullable: true),
                    InstallDate = table.Column<string>(type: "nvarchar(20)", maxLength: 20, nullable: true),
                    Signature = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_InstalledSoftwares", x => x.Id);
                    table.ForeignKey(
                        name: "FK_InstalledSoftwares_Computers_ComputerId",
                        column: x => x.ComputerId,
                        principalTable: "Computers",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "Monitors",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Model = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: true),
                    Manufacturer = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    SerialNumber = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: true),
                    ComputerId = table.Column<int>(type: "int", nullable: false),
                    Signature = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Monitors", x => x.Id);
                    table.ForeignKey(
                        name: "FK_Monitors_Computers_ComputerId",
                        column: x => x.ComputerId,
                        principalTable: "Computers",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "NetworkAdapters",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Name = table.Column<string>(type: "nvarchar(160)", maxLength: 160, nullable: false),
                    MacAddress = table.Column<string>(type: "nvarchar(17)", maxLength: 17, nullable: true),
                    IpAddress = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: true),
                    SpeedMbps = table.Column<int>(type: "int", nullable: true),
                    Status = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true),
                    IsWifi = table.Column<bool>(type: "bit", nullable: false),
                    IsDhcp = table.Column<bool>(type: "bit", nullable: false),
                    ComputerId = table.Column<int>(type: "int", nullable: false),
                    Signature = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_NetworkAdapters", x => x.Id);
                    table.ForeignKey(
                        name: "FK_NetworkAdapters_Computers_ComputerId",
                        column: x => x.ComputerId,
                        principalTable: "Computers",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "Peripherals",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    DeviceName = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: false),
                    DeviceType = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true),
                    Status = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true),
                    ComputerId = table.Column<int>(type: "int", nullable: false),
                    Signature = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Peripherals", x => x.Id);
                    table.ForeignKey(
                        name: "FK_Peripherals_Computers_ComputerId",
                        column: x => x.ComputerId,
                        principalTable: "Computers",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "Rams",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    BankLabel = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true),
                    CapacityGB = table.Column<int>(type: "int", nullable: false),
                    SpeedMHz = table.Column<int>(type: "int", nullable: false),
                    Manufacturer = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    PartNumber = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: true),
                    SerialNumber = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: true),
                    ComputerId = table.Column<int>(type: "int", nullable: false),
                    Signature = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Rams", x => x.Id);
                    table.ForeignKey(
                        name: "FK_Rams_Computers_ComputerId",
                        column: x => x.ComputerId,
                        principalTable: "Computers",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_AppUserPermissions_AppUserId_PermissionKey",
                table: "AppUserPermissions",
                columns: new[] { "AppUserId", "PermissionKey" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_AppUsers_Username",
                table: "AppUsers",
                column: "Username",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_ComputerAuditEntries_ComputerId_PerformedAtUtc",
                table: "ComputerAuditEntries",
                columns: new[] { "ComputerId", "PerformedAtUtc" });

            migrationBuilder.CreateIndex(
                name: "IX_Computers_DepartmentName",
                table: "Computers",
                column: "DepartmentName");

            migrationBuilder.CreateIndex(
                name: "IX_Computers_IPv4Address",
                table: "Computers",
                column: "IPv4Address");

            migrationBuilder.CreateIndex(
                name: "IX_Computers_LastSeenAtUtc",
                table: "Computers",
                column: "LastSeenAtUtc");

            migrationBuilder.CreateIndex(
                name: "IX_Computers_MacAddress",
                table: "Computers",
                column: "MacAddress");

            migrationBuilder.CreateIndex(
                name: "IX_Computers_MachineName",
                table: "Computers",
                column: "MachineName");

            migrationBuilder.CreateIndex(
                name: "IX_Computers_PersonnelCode",
                table: "Computers",
                column: "PersonnelCode");

            migrationBuilder.CreateIndex(
                name: "IX_ComputerSecurityStatuses_ComputerId",
                table: "ComputerSecurityStatuses",
                column: "ComputerId",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_ComputerSecurityStatuses_Score",
                table: "ComputerSecurityStatuses",
                column: "Score");

            migrationBuilder.CreateIndex(
                name: "IX_CredentialAuditLogs_CredentialId_TimestampUtc",
                table: "CredentialAuditLogs",
                columns: new[] { "CredentialId", "TimestampUtc" });

            migrationBuilder.CreateIndex(
                name: "IX_Disks_ComputerId_Signature",
                table: "Disks",
                columns: new[] { "ComputerId", "Signature" });

            migrationBuilder.CreateIndex(
                name: "IX_EntityAuditLogs_TableName_RecordId",
                table: "EntityAuditLogs",
                columns: new[] { "TableName", "RecordId" });

            migrationBuilder.CreateIndex(
                name: "IX_EntityAuditLogs_TimestampUtc",
                table: "EntityAuditLogs",
                column: "TimestampUtc");

            migrationBuilder.CreateIndex(
                name: "IX_EntityAuditLogs_Username",
                table: "EntityAuditLogs",
                column: "Username");

            migrationBuilder.CreateIndex(
                name: "IX_Gpus_ComputerId_Signature",
                table: "Gpus",
                columns: new[] { "ComputerId", "Signature" });

            migrationBuilder.CreateIndex(
                name: "IX_HardwareAlerts_Status_DetectedAtUtc",
                table: "HardwareAlerts",
                columns: new[] { "Status", "DetectedAtUtc" });

            migrationBuilder.CreateIndex(
                name: "IX_InstalledSoftwares_ComputerId_Signature",
                table: "InstalledSoftwares",
                columns: new[] { "ComputerId", "Signature" });

            migrationBuilder.CreateIndex(
                name: "IX_LicenseItems_ExpirationDateUtc",
                table: "LicenseItems",
                column: "ExpirationDateUtc");

            migrationBuilder.CreateIndex(
                name: "IX_Monitors_ComputerId_Signature",
                table: "Monitors",
                columns: new[] { "ComputerId", "Signature" });

            migrationBuilder.CreateIndex(
                name: "IX_NetworkAdapters_ComputerId_Signature",
                table: "NetworkAdapters",
                columns: new[] { "ComputerId", "Signature" });

            migrationBuilder.CreateIndex(
                name: "IX_Peripherals_ComputerId_Signature",
                table: "Peripherals",
                columns: new[] { "ComputerId", "Signature" });

            migrationBuilder.CreateIndex(
                name: "IX_Rams_ComputerId_Signature",
                table: "Rams",
                columns: new[] { "ComputerId", "Signature" });

            migrationBuilder.CreateIndex(
                name: "IX_UserAccessLogs_TimestampUtc",
                table: "UserAccessLogs",
                column: "TimestampUtc");

            migrationBuilder.CreateIndex(
                name: "IX_VaultCredentials_Category",
                table: "VaultCredentials",
                column: "Category");

            migrationBuilder.CreateIndex(
                name: "IX_VaultCredentials_HostOrIp",
                table: "VaultCredentials",
                column: "HostOrIp");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "AppUserPermissions");

            migrationBuilder.DropTable(
                name: "ComputerAuditEntries");

            migrationBuilder.DropTable(
                name: "ComputerSecurityStatuses");

            migrationBuilder.DropTable(
                name: "CredentialAuditLogs");

            migrationBuilder.DropTable(
                name: "Disks");

            migrationBuilder.DropTable(
                name: "EntityAuditLogs");

            migrationBuilder.DropTable(
                name: "Gpus");

            migrationBuilder.DropTable(
                name: "HardwareAlerts");

            migrationBuilder.DropTable(
                name: "InstalledSoftwares");

            migrationBuilder.DropTable(
                name: "LicenseItems");

            migrationBuilder.DropTable(
                name: "Monitors");

            migrationBuilder.DropTable(
                name: "NetworkAdapters");

            migrationBuilder.DropTable(
                name: "Peripherals");

            migrationBuilder.DropTable(
                name: "Rams");

            migrationBuilder.DropTable(
                name: "UserAccessLogs");

            migrationBuilder.DropTable(
                name: "VaultCredentials");

            migrationBuilder.DropTable(
                name: "AppUsers");

            migrationBuilder.DropTable(
                name: "Computers");
        }
    }
}
