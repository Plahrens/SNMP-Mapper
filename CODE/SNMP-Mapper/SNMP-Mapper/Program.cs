using SNMP_Mapper.Components;
using SNMP_Mapper.Services;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();

builder.Services.AddSingleton<NetworkStore>();
builder.Services.AddSingleton<SnmpClient>();
builder.Services.AddSingleton<ReachabilityService>();
builder.Services.AddSingleton<PrometheusService>();
builder.Services.AddSingleton<InterrogationService>();
builder.Services.AddSingleton<TopologyService>();
builder.Services.AddSingleton<DiscoveryService>();
builder.Services.AddSingleton<SimulationService>();
builder.Services.AddSingleton<PollingService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<PollingService>());

var app = builder.Build();

// Configure the HTTP request pipeline.
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
    // The default HSTS value is 30 days. You may want to change this for production scenarios, see https://aka.ms/aspnetcore-hsts.
    app.UseHsts();
}
app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);
app.UseHttpsRedirection();

app.UseAntiforgery();

app.MapStaticAssets();
app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();

app.Run();
