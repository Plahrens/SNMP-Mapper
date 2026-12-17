using SNMP_Mapper.Components;
using SNMP_Mapper.Services;

var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    ContentRootPath = Microsoft.Extensions.Hosting.WindowsServices.WindowsServiceHelpers.IsWindowsService() ? AppContext.BaseDirectory : default
});
builder.Host.UseWindowsService(o => o.ServiceName = WindowsServiceManager.ServiceName);
builder.Services.AddSingleton<WindowsServiceManager>();

var webSettings = NetworkStore.ReadSettings(builder.Environment.ContentRootPath);
var webPort = webSettings is { WebPort: > 0 and <= 65535 } ? webSettings.WebPort : 8011;
builder.WebHost.UseUrls($"http://{(webSettings?.WebListenAllInterfaces == true ? "0.0.0.0" : "localhost")}:{webPort}");

// Add services to the container.
builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();

builder.Services.AddSingleton<NetworkStore>();
builder.Services.AddSingleton<SnmpClient>();
builder.Services.AddSingleton<MapperPeerService>();
builder.Services.AddSingleton<ReachabilityService>();
builder.Services.AddSingleton<PrometheusService>();
builder.Services.AddSingleton<PostgresService>();
builder.Services.AddSingleton<InterrogationService>();
builder.Services.AddSingleton<TopologyService>();
builder.Services.AddSingleton<MacResolverService>();
builder.Services.AddSingleton<DiscoveryService>();
builder.Services.AddSingleton<SimulationService>();
builder.Services.AddSingleton<PollingService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<PollingService>());

builder.Services.AddHttpForwarder();

var app = builder.Build();

// Serve this instance under the prefix supplied by an upstream SNMP-Mapper, then forward /peer/{id}/... onward.
app.UsePeerPathBase();
app.UseWebSockets();
app.UsePeerProxy();

// Configure the HTTP request pipeline.
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
    // The default HSTS value is 30 days. You may want to change this for production scenarios, see https://aka.ms/aspnetcore-hsts.
    app.UseHsts();
}
app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);
app.UseWhen(ctx => !ctx.Request.Headers.ContainsKey(PeerProxy.PrefixHeader), b => b.UseHttpsRedirection());

app.UseAntiforgery();

var staticManifest = Path.Combine(AppContext.BaseDirectory, $"{typeof(Program).Assembly.GetName().Name}.staticwebassets.endpoints.json");
if (File.Exists(staticManifest))
    app.MapStaticAssets(staticManifest);
else if (Directory.Exists(Path.Combine(AppContext.BaseDirectory, "wwwroot")))
    app.UseStaticFiles(new StaticFileOptions
    {
        FileProvider = new Microsoft.Extensions.FileProviders.PhysicalFileProvider(Path.Combine(AppContext.BaseDirectory, "wwwroot"))
    });
else
    app.Logger.LogWarning("No static web assets found in {Dir}; UI styling and scripts will be unavailable.", AppContext.BaseDirectory);
app.MapGet("/api/backup/export", (NetworkStore store) =>
    Results.File(store.ExportBackup(), "application/json", $"snmp-mapper-backup-{DateTime.Now:yyyyMMdd-HHmm}.json"));
app.MapGet("/api/settings/export", (NetworkStore store) =>
    Results.File(
        System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(store.Settings, new System.Text.Json.JsonSerializerOptions { WriteIndented = true }),
        "application/json", $"snmp-mapper-settings-{DateTime.Now:yyyyMMdd-HHmm}.json"));
app.MapGet(MapperPeerService.InfoPath, (MapperPeerService peers, NetworkStore store) =>
    store.Settings.ShareWithPeers ? Results.Ok(peers.GetInfo()) : Results.NotFound());
app.MapGet(MapperPeerService.SnapshotPath, async (string? via, MapperPeerService peers, NetworkStore store, CancellationToken ct) =>
{
    if (!store.Settings.ShareWithPeers) return Results.NotFound();
    try { return Results.Ok(await peers.GetSnapshotAsync(MapperPeerService.ParsePath(via), ct)); }
    catch (KeyNotFoundException ex) { return Results.NotFound(ex.Message); }
    catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or InvalidDataException or TaskCanceledException)
    { return Results.Problem(ex.Message, statusCode: StatusCodes.Status502BadGateway); }
});
app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();

app.Run();
