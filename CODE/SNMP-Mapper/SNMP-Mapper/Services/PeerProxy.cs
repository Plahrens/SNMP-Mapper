using System.Net;
using Yarp.ReverseProxy.Forwarder;

namespace SNMP_Mapper.Services;

/// <summary>
/// Reverse-proxies the complete web UI of another SNMP-Mapper instance under /peer/{deviceId}/...
/// Each instance only talks to its direct peer, so nested instances (/peer/A/peer/B/peer/C/...) are reached
/// hop-by-hop through every layer, without any of the deeper instances needing to be exposed to the browser.
/// </summary>
public static class PeerProxy
{
    /// <summary>Path prefix (as seen by the browser) under which this instance is served.</summary>
    public const string PrefixHeader = "X-SnmpMapper-Prefix";
    /// <summary>Breadcrumb trail of instances traversed so far: "path=name,path=name" (URL-escaped parts).</summary>
    public const string TrailHeader = "X-SnmpMapper-Trail";
    public const string TrailItemKey = "SnmpMapper.Trail";

    private static readonly HttpMessageInvoker Client = new(new SocketsHttpHandler
    {
        UseProxy = false,
        AllowAutoRedirect = false,
        AutomaticDecompression = DecompressionMethods.None,
        UseCookies = false,
        ConnectTimeout = TimeSpan.FromSeconds(10),
        EnableMultipleHttp2Connections = true,
    });

    public record TrailEntry(string Path, string Name);

    public static string Encode(IEnumerable<TrailEntry> trail) =>
        string.Join(',', trail.Select(t => $"{Uri.EscapeDataString(t.Path)}={Uri.EscapeDataString(t.Name)}"));

    public static List<TrailEntry> Decode(string? value) =>
        (value ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries)
            .Select(p => p.Split('=', 2))
            .Where(p => p.Length == 2)
            .Select(p => new TrailEntry(Uri.UnescapeDataString(p[0]), Uri.UnescapeDataString(p[1])))
            .ToList();

    /// <summary>Applies the path base forwarded by an upstream SNMP-Mapper so links/base href resolve through the proxy chain.</summary>
    public static void UsePeerPathBase(this WebApplication app) => app.Use(async (ctx, next) =>
    {
        var prefix = ctx.Request.Headers[PrefixHeader].ToString();
        if (prefix.StartsWith('/') && !prefix.Contains("//") && !prefix.Contains(".."))
            ctx.Request.PathBase = new PathString(prefix.TrimEnd('/'));
        var trail = ctx.Request.Headers[TrailHeader].ToString();
        if (!string.IsNullOrEmpty(trail)) ctx.Items[TrailItemKey] = trail;
        await next();
    });

    /// <summary>Forwards /peer/{deviceId}/... to that device's SNMP-Mapper instance (HTTP, WebSockets and streaming).</summary>
    public static void UsePeerProxy(this WebApplication app) => app.Use(async (ctx, next) =>
    {
        var path = ctx.Request.Path.Value ?? "";
        if (!path.StartsWith("/peer/", StringComparison.OrdinalIgnoreCase)) { await next(); return; }
        var rest = path["/peer/".Length..];
        var slash = rest.IndexOf('/');
        var idText = slash < 0 ? rest : rest[..slash];
        if (!Guid.TryParse(idText, out var id)) { await next(); return; }

        var store = ctx.RequestServices.GetRequiredService<NetworkStore>();
        var dev = store.GetDevice(id);
        var svc = dev?.MapperService;
        if (dev is null || svc is null || string.IsNullOrWhiteSpace(dev.IpAddress))
        {
            ctx.Response.StatusCode = StatusCodes.Status404NotFound;
            await ctx.Response.WriteAsync("This device is not a known SNMP-Mapper peer on this instance.");
            return;
        }

        var prefix = $"{ctx.Request.PathBase}/peer/{id}";
        if (slash < 0)
        {
            // Ensure a trailing slash so relative URLs resolve inside the peer.
            ctx.Response.Redirect(prefix + "/" + ctx.Request.QueryString);
            return;
        }
        var remotePath = rest[slash..];

        var trail = Decode(ctx.Items[TrailItemKey] as string);
        if (trail.Count == 0)
            trail.Add(new TrailEntry($"{ctx.Request.PathBase}/", Environment.MachineName));
        trail.Add(new TrailEntry(prefix + "/", dev.Name));
        var forwarder = ctx.RequestServices.GetRequiredService<IHttpForwarder>();
        var error = await forwarder.SendAsync(ctx, $"http://{dev.IpAddress}:{svc.Port}/", Client,
            new ForwarderRequestConfig { ActivityTimeout = TimeSpan.FromMinutes(15) },
            new Transformer(remotePath, prefix, Encode(trail)));

        if (error != ForwarderError.None && !ctx.Response.HasStarted)
        {
            ctx.Response.StatusCode = StatusCodes.Status502BadGateway;
            ctx.Response.ContentType = "text/plain";
            await ctx.Response.WriteAsync(
                $"Could not reach SNMP-Mapper on {dev.Name} ({dev.IpAddress}:{svc.Port}): {error}. " +
                "Make sure it is running, listens on all interfaces, and its firewall allows that port.");
        }
    });

    private sealed class Transformer(string path, string prefix, string trail) : HttpTransformer
    {
        public override async ValueTask TransformRequestAsync(HttpContext httpContext, HttpRequestMessage proxyRequest,
            string destinationPrefix, CancellationToken cancellationToken)
        {
            await base.TransformRequestAsync(httpContext, proxyRequest, destinationPrefix, cancellationToken);
            proxyRequest.RequestUri = RequestUtilities.MakeDestinationAddress(destinationPrefix, new PathString(path), httpContext.Request.QueryString);
            proxyRequest.Headers.Remove(PrefixHeader);
            proxyRequest.Headers.Remove(TrailHeader);
            proxyRequest.Headers.TryAddWithoutValidation(PrefixHeader, prefix);
            proxyRequest.Headers.TryAddWithoutValidation(TrailHeader, trail);
            proxyRequest.Headers.Host = null;
        }
    }
}
