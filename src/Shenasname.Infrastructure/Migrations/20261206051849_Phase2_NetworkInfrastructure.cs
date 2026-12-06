using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Shenasname.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class Phase2_NetworkInfrastructure : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "AuthorizedNetworkDevices",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    MacAddress = table.Column<string>(type: "nvarchar(17)", maxLength: 17, nullable: false),
                    DeviceName = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: false),
                    DeviceCategory = table.Column<string>(type: "nvarchar(60)", maxLength: 60, nullable: false),
                    ExpectedIp = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: true),
                    Vendor = table.Column<string>(type: "nvarchar(120)", maxLength: 120, nullable: true),
                    ModelHint = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    OwnerPersonnelCode = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    OwnerFullName = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    DepartmentName = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    IsCritical = table.Column<bool>(type: "bit", nullable: false),
                    IsTemporaryGuest = table.Column<bool>(type: "bit", nullable: false),
                    ExpiresAtUtc = table.Column<DateTime>(type: "datetime2", nullable: true),
                    IsBlocked = table.Column<bool>(type: "bit", nullable: false),
                    Notes = table.Column<string>(type: "nvarchar(500)", maxLength: 500, nullable: true),
                    ApprovedBy = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    CreatedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AuthorizedNetworkDevices", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "CameraDevices",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Brand = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    Model = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    CameraName = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    MacAddress = table.Column<string>(type: "nvarchar(17)", maxLength: 17, nullable: true),
                    IpAddress = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: false),
                    SwitchCode = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    NvrStorage = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    NvrStorage2 = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    NvrStorage3 = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    Location = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    Status = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    CameraType = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    Resolution = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    Lens = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    NightVision = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    Microphone = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    IsCustoms = table.Column<bool>(type: "bit", nullable: false),
                    IsOnline = table.Column<bool>(type: "bit", nullable: false),
                    LastSeenAtUtc = table.Column<DateTime>(type: "datetime2", nullable: true),
                    IsManuallyEdited = table.Column<bool>(type: "bit", nullable: false),
                    OnvifPort = table.Column<int>(type: "int", nullable: true),
                    FirmwareVersion = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    SerialNumber = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    MapX = table.Column<double>(type: "float", nullable: false),
                    MapY = table.Column<double>(type: "float", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_CameraDevices", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "DevicePresenceLogs",
                columns: table => new
                {
                    Id = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    MacAddress = table.Column<string>(type: "nvarchar(17)", maxLength: 17, nullable: false),
                    DeviceName = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: true),
                    IpAddress = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: true),
                    EventType = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: false),
                    LocationInfo = table.Column<string>(type: "nvarchar(300)", maxLength: 300, nullable: true),
                    Details = table.Column<string>(type: "nvarchar(600)", maxLength: 600, nullable: true),
                    OccurredAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_DevicePresenceLogs", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "IpReservations",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    TargetKey = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false),
                    ReservedBy = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: false),
                    Note = table.Column<string>(type: "nvarchar(500)", maxLength: 500, nullable: true),
                    ReservedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_IpReservations", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "MikrotikAntennas",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    IdentityName = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: false),
                    Model = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    FormFactor = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    SerialNumber = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    RouterOsVersion = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    IpAddress = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: false),
                    MacAddress = table.Column<string>(type: "nvarchar(17)", maxLength: 17, nullable: true),
                    WebFigPort = table.Column<int>(type: "int", nullable: false),
                    WinBoxPort = table.Column<int>(type: "int", nullable: false),
                    EncryptedSnmpCommunity = table.Column<string>(type: "nvarchar(300)", maxLength: 300, nullable: true),
                    SnmpNonceBase64 = table.Column<string>(type: "nvarchar(40)", maxLength: 40, nullable: true),
                    SnmpTagBase64 = table.Column<string>(type: "nvarchar(40)", maxLength: 40, nullable: true),
                    SnmpKeyVersion = table.Column<int>(type: "int", nullable: false),
                    WirelessMode = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    Ssid = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    FrequencyMhz = table.Column<int>(type: "int", nullable: true),
                    ChannelWidth = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    WirelessBand = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    SignalStrengthDbm = table.Column<int>(type: "int", nullable: true),
                    NoiseFloorDbm = table.Column<int>(type: "int", nullable: true),
                    SnrDb = table.Column<int>(type: "int", nullable: true),
                    CcqPercent = table.Column<int>(type: "int", nullable: true),
                    TxRateMbps = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    RxRateMbps = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    PeerAntennaIp = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: true),
                    PeerAntennaName = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    PeerMacAddress = table.Column<string>(type: "nvarchar(17)", maxLength: 17, nullable: true),
                    LinkDistanceKm = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    SwitchCode = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    SwitchPort = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    DepartmentName = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    Location = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: true),
                    CpuLoadPercent = table.Column<int>(type: "int", nullable: true),
                    MemoryUsagePercent = table.Column<int>(type: "int", nullable: true),
                    Voltage = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    TemperatureC = table.Column<int>(type: "int", nullable: true),
                    SysUptime = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    Status = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: false),
                    IsOnline = table.Column<bool>(type: "bit", nullable: false),
                    IsManuallyEdited = table.Column<bool>(type: "bit", nullable: false),
                    LastLatencyMs = table.Column<long>(type: "bigint", nullable: true),
                    LastSeenAtUtc = table.Column<DateTime>(type: "datetime2", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_MikrotikAntennas", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "NetworkDiscoveredDevices",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    MacAddress = table.Column<string>(type: "nvarchar(17)", maxLength: 17, nullable: false),
                    CurrentIpAddress = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: true),
                    PreviousIpAddress = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: true),
                    Hostname = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: true),
                    Vendor = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    DeviceType = table.Column<string>(type: "nvarchar(80)", maxLength: 80, nullable: false),
                    ModelHint = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: true),
                    IsRandomizedMac = table.Column<bool>(type: "bit", nullable: false),
                    AuthorizationStatus = table.Column<string>(type: "nvarchar(40)", maxLength: 40, nullable: false),
                    WhitelistSource = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    ExpectedIp = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: true),
                    MatchedAssetName = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: true),
                    OwnerPersonnelCode = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    OwnerFullName = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    DepartmentName = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    ConnectedSwitchName = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    ConnectedSwitchPort = table.Column<string>(type: "nvarchar(80)", maxLength: 80, nullable: true),
                    ConnectedAccessPoint = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    SignalStrengthDbm = table.Column<int>(type: "int", nullable: true),
                    EstimatedLocation = table.Column<string>(type: "nvarchar(300)", maxLength: 300, nullable: true),
                    OpenPortsSummary = table.Column<string>(type: "nvarchar(250)", maxLength: 250, nullable: true),
                    DiscoverySource = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    IsOnline = table.Column<bool>(type: "bit", nullable: false),
                    IsCritical = table.Column<bool>(type: "bit", nullable: false),
                    FirstSeenAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false),
                    LastSeenAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false),
                    LastStateChangeAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false),
                    AlertAcknowledged = table.Column<bool>(type: "bit", nullable: false),
                    AlertAcknowledgedBy = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_NetworkDiscoveredDevices", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "NetworkPrinters",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    PrinterName = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: false),
                    Model = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    Manufacturer = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    SerialNumber = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    ConnectionType = table.Column<string>(type: "nvarchar(20)", maxLength: 20, nullable: false),
                    IpAddress = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: true),
                    MacAddress = table.Column<string>(type: "nvarchar(17)", maxLength: 17, nullable: true),
                    SwitchCode = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    HostComputerId = table.Column<int>(type: "int", nullable: true),
                    DepartmentName = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    Location = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    Status = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: false),
                    BlackTonerLevel = table.Column<int>(type: "int", nullable: true),
                    CyanTonerLevel = table.Column<int>(type: "int", nullable: true),
                    MagentaTonerLevel = table.Column<int>(type: "int", nullable: true),
                    YellowTonerLevel = table.Column<int>(type: "int", nullable: true),
                    DrumLifeLevel = table.Column<int>(type: "int", nullable: true),
                    IsColor = table.Column<bool>(type: "bit", nullable: false),
                    TotalPageCount = table.Column<long>(type: "bigint", nullable: false),
                    LastSnmpSyncUtc = table.Column<DateTime>(type: "datetime2", nullable: true),
                    CreatedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_NetworkPrinters", x => x.Id);
                    table.ForeignKey(
                        name: "FK_NetworkPrinters_Computers_HostComputerId",
                        column: x => x.HostComputerId,
                        principalTable: "Computers",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.SetNull);
                });

            migrationBuilder.CreateTable(
                name: "NetworkSwitches",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Brand = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    Model = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    SwitchName = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: false),
                    SwitchCode = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: false),
                    Location = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: true),
                    UpsCode = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    MacAddress = table.Column<string>(type: "nvarchar(17)", maxLength: 17, nullable: true),
                    IpAddress = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: true),
                    Vlan1 = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    Vlan30 = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    Trunk = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    UpLink = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    LinkType = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    Status = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    CableLabel = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    SwitchLabel = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    SwitchRole = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    ParentSwitchCode = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    ParentSwitchIp = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: true),
                    LocalUplinkPort = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    RemoteUplinkPort = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    SnmpEnabled = table.Column<bool>(type: "bit", nullable: false),
                    SnmpPort = table.Column<int>(type: "int", nullable: false),
                    EncryptedSnmpCommunity = table.Column<string>(type: "nvarchar(300)", maxLength: 300, nullable: true),
                    SnmpNonceBase64 = table.Column<string>(type: "nvarchar(40)", maxLength: 40, nullable: true),
                    SnmpTagBase64 = table.Column<string>(type: "nvarchar(40)", maxLength: 40, nullable: true),
                    SnmpKeyVersion = table.Column<int>(type: "int", nullable: false),
                    SerialNumber = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    IosVersion = table.Column<string>(type: "nvarchar(250)", maxLength: 250, nullable: true),
                    SysUptime = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    TotalPorts = table.Column<int>(type: "int", nullable: true),
                    ActivePorts = table.Column<int>(type: "int", nullable: true),
                    LanPortsCount = table.Column<int>(type: "int", nullable: true),
                    FiberPortsCount = table.Column<int>(type: "int", nullable: true),
                    PoePortsCount = table.Column<int>(type: "int", nullable: true),
                    CpuUsage = table.Column<int>(type: "int", nullable: true),
                    Temperature = table.Column<int>(type: "int", nullable: true),
                    PoEStatus = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    PoeTotalBudgetWatts = table.Column<int>(type: "int", nullable: true),
                    PoeConsumedWatts = table.Column<int>(type: "int", nullable: true),
                    PoeRemainingWatts = table.Column<int>(type: "int", nullable: true),
                    CdpNeighborsJson = table.Column<string>(type: "nvarchar(max)", maxLength: 8000, nullable: true),
                    UplinksJson = table.Column<string>(type: "nvarchar(max)", maxLength: 8000, nullable: true),
                    PortConfigsJson = table.Column<string>(type: "nvarchar(max)", maxLength: 30000, nullable: true),
                    LastSnmpScanUtc = table.Column<DateTime>(type: "datetime2", nullable: true),
                    LastKnownOnline = table.Column<bool>(type: "bit", nullable: true),
                    LastLatencyMs = table.Column<long>(type: "bigint", nullable: true),
                    MapX = table.Column<double>(type: "float", nullable: false),
                    MapY = table.Column<double>(type: "float", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_NetworkSwitches", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "NvrDevices",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Brand = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    Model = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    Location = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    IpLan1 = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: false),
                    IpLan2 = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: true),
                    MacAddress = table.Column<string>(type: "nvarchar(17)", maxLength: 17, nullable: true),
                    SwitchCode = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    IsOnline = table.Column<bool>(type: "bit", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_NvrDevices", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "SubnetConfigs",
                columns: table => new
                {
                    Id = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false),
                    Title = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: false),
                    PrefixesJson = table.Column<string>(type: "nvarchar(2000)", maxLength: 2000, nullable: false),
                    Cidr = table.Column<int>(type: "int", nullable: false),
                    GatewayIp = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: true),
                    Category = table.Column<int>(type: "int", nullable: false),
                    Icon = table.Column<string>(type: "nvarchar(60)", maxLength: 60, nullable: false),
                    Color = table.Column<string>(type: "nvarchar(30)", maxLength: 30, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SubnetConfigs", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "UpsDevices",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Brand = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    ModelSerial = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    UpsCode = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: false),
                    PowerKva = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    IpAddress = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: true),
                    Location = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: true),
                    LastInspectionDateUtc = table.Column<DateTime>(type: "datetime2", nullable: true),
                    InspectionFormUrl = table.Column<string>(type: "nvarchar(500)", maxLength: 500, nullable: true),
                    BatteryCount = table.Column<int>(type: "int", nullable: true),
                    DeviceStatus = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    SeparateInput = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    OutputDistributionBoard = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    FireAlarm = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    TempControlSystem = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    VideoSurveillance = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    EnvironmentTemp = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: true),
                    IsolatedEnvironment = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: true),
                    IsOnline = table.Column<bool>(type: "bit", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_UpsDevices", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "VoipPhones",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Extension = table.Column<string>(type: "nvarchar(20)", maxLength: 20, nullable: false),
                    PersonnelCode = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    FullName = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    Department = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    JobTitle = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    IsActiveInBizagi = table.Column<bool>(type: "bit", nullable: false),
                    Brand = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: false),
                    Model = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    IpAddress = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: true),
                    Port = table.Column<int>(type: "int", nullable: true),
                    MacAddress = table.Column<string>(type: "nvarchar(17)", maxLength: 17, nullable: true),
                    SwitchCode = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    FirmwareVersion = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    RegistrationStatus = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: false),
                    LatencyMs = table.Column<int>(type: "int", nullable: true),
                    PhysicalLocation = table.Column<string>(type: "nvarchar(250)", maxLength: 250, nullable: true),
                    LastSeenAtUtc = table.Column<DateTime>(type: "datetime2", nullable: true),
                    CreatedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_VoipPhones", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "MikrotikScanConflicts",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    AntennaId = table.Column<int>(type: "int", nullable: false),
                    IpAddress = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: false),
                    CurrentIdentityName = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    DiscoveredIdentityName = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    CurrentModel = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    DiscoveredModel = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    CurrentMacAddress = table.Column<string>(type: "nvarchar(17)", maxLength: 17, nullable: true),
                    DiscoveredMacAddress = table.Column<string>(type: "nvarchar(17)", maxLength: 17, nullable: true),
                    CurrentSsid = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    DiscoveredSsid = table.Column<string>(type: "nvarchar(150)", maxLength: 150, nullable: true),
                    CurrentWirelessMode = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    DiscoveredWirelessMode = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    CurrentFrequencyMhz = table.Column<int>(type: "int", nullable: true),
                    DiscoveredFrequencyMhz = table.Column<int>(type: "int", nullable: true),
                    CurrentSwitchCode = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    DiscoveredSwitchCode = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: true),
                    CurrentPeerIp = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: true),
                    DiscoveredPeerIp = table.Column<string>(type: "nvarchar(45)", maxLength: 45, nullable: true),
                    ConflictSummary = table.Column<string>(type: "nvarchar(1000)", maxLength: 1000, nullable: true),
                    Status = table.Column<string>(type: "nvarchar(50)", maxLength: 50, nullable: false),
                    DetectedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: false),
                    ResolvedAtUtc = table.Column<DateTime>(type: "datetime2", nullable: true),
                    ResolvedBy = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_MikrotikScanConflicts", x => x.Id);
                    table.ForeignKey(
                        name: "FK_MikrotikScanConflicts_MikrotikAntennas_AntennaId",
                        column: x => x.AntennaId,
                        principalTable: "MikrotikAntennas",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_AuthorizedNetworkDevices_ExpectedIp",
                table: "AuthorizedNetworkDevices",
                column: "ExpectedIp");

            migrationBuilder.CreateIndex(
                name: "IX_AuthorizedNetworkDevices_MacAddress",
                table: "AuthorizedNetworkDevices",
                column: "MacAddress",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_CameraDevices_IpAddress",
                table: "CameraDevices",
                column: "IpAddress",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_CameraDevices_MacAddress",
                table: "CameraDevices",
                column: "MacAddress");

            migrationBuilder.CreateIndex(
                name: "IX_CameraDevices_SwitchCode",
                table: "CameraDevices",
                column: "SwitchCode");

            migrationBuilder.CreateIndex(
                name: "IX_DevicePresenceLogs_MacAddress_OccurredAtUtc",
                table: "DevicePresenceLogs",
                columns: new[] { "MacAddress", "OccurredAtUtc" });

            migrationBuilder.CreateIndex(
                name: "IX_DevicePresenceLogs_OccurredAtUtc",
                table: "DevicePresenceLogs",
                column: "OccurredAtUtc");

            migrationBuilder.CreateIndex(
                name: "IX_IpReservations_TargetKey",
                table: "IpReservations",
                column: "TargetKey",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_MikrotikAntennas_IpAddress",
                table: "MikrotikAntennas",
                column: "IpAddress",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_MikrotikAntennas_MacAddress",
                table: "MikrotikAntennas",
                column: "MacAddress");

            migrationBuilder.CreateIndex(
                name: "IX_MikrotikAntennas_SwitchCode",
                table: "MikrotikAntennas",
                column: "SwitchCode");

            migrationBuilder.CreateIndex(
                name: "IX_MikrotikScanConflicts_AntennaId_Status",
                table: "MikrotikScanConflicts",
                columns: new[] { "AntennaId", "Status" });

            migrationBuilder.CreateIndex(
                name: "IX_NetworkDiscoveredDevices_AuthorizationStatus_IsOnline",
                table: "NetworkDiscoveredDevices",
                columns: new[] { "AuthorizationStatus", "IsOnline" });

            migrationBuilder.CreateIndex(
                name: "IX_NetworkDiscoveredDevices_CurrentIpAddress",
                table: "NetworkDiscoveredDevices",
                column: "CurrentIpAddress");

            migrationBuilder.CreateIndex(
                name: "IX_NetworkDiscoveredDevices_LastSeenAtUtc",
                table: "NetworkDiscoveredDevices",
                column: "LastSeenAtUtc");

            migrationBuilder.CreateIndex(
                name: "IX_NetworkDiscoveredDevices_MacAddress",
                table: "NetworkDiscoveredDevices",
                column: "MacAddress",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_NetworkPrinters_HostComputerId",
                table: "NetworkPrinters",
                column: "HostComputerId");

            migrationBuilder.CreateIndex(
                name: "IX_NetworkPrinters_IpAddress",
                table: "NetworkPrinters",
                column: "IpAddress");

            migrationBuilder.CreateIndex(
                name: "IX_NetworkPrinters_MacAddress",
                table: "NetworkPrinters",
                column: "MacAddress");

            migrationBuilder.CreateIndex(
                name: "IX_NetworkSwitches_IpAddress",
                table: "NetworkSwitches",
                column: "IpAddress");

            migrationBuilder.CreateIndex(
                name: "IX_NetworkSwitches_MacAddress",
                table: "NetworkSwitches",
                column: "MacAddress");

            migrationBuilder.CreateIndex(
                name: "IX_NetworkSwitches_ParentSwitchCode",
                table: "NetworkSwitches",
                column: "ParentSwitchCode");

            migrationBuilder.CreateIndex(
                name: "IX_NetworkSwitches_SwitchCode",
                table: "NetworkSwitches",
                column: "SwitchCode",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_NvrDevices_IpLan1",
                table: "NvrDevices",
                column: "IpLan1",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_NvrDevices_MacAddress",
                table: "NvrDevices",
                column: "MacAddress");

            migrationBuilder.CreateIndex(
                name: "IX_SubnetConfigs_Category",
                table: "SubnetConfigs",
                column: "Category");

            migrationBuilder.CreateIndex(
                name: "IX_UpsDevices_UpsCode",
                table: "UpsDevices",
                column: "UpsCode",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_VoipPhones_Extension",
                table: "VoipPhones",
                column: "Extension",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_VoipPhones_IpAddress",
                table: "VoipPhones",
                column: "IpAddress");

            migrationBuilder.CreateIndex(
                name: "IX_VoipPhones_MacAddress",
                table: "VoipPhones",
                column: "MacAddress");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "AuthorizedNetworkDevices");

            migrationBuilder.DropTable(
                name: "CameraDevices");

            migrationBuilder.DropTable(
                name: "DevicePresenceLogs");

            migrationBuilder.DropTable(
                name: "IpReservations");

            migrationBuilder.DropTable(
                name: "MikrotikScanConflicts");

            migrationBuilder.DropTable(
                name: "NetworkDiscoveredDevices");

            migrationBuilder.DropTable(
                name: "NetworkPrinters");

            migrationBuilder.DropTable(
                name: "NetworkSwitches");

            migrationBuilder.DropTable(
                name: "NvrDevices");

            migrationBuilder.DropTable(
                name: "SubnetConfigs");

            migrationBuilder.DropTable(
                name: "UpsDevices");

            migrationBuilder.DropTable(
                name: "VoipPhones");

            migrationBuilder.DropTable(
                name: "MikrotikAntennas");
        }
    }
}
