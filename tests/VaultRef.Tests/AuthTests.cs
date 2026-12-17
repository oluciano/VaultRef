using System.Net;
using System.Text;
using VaultRef;
using Xunit;

namespace VaultRef.Tests;

public class AuthTests
{
    private sealed class FakeVault : HttpMessageHandler
    {
        public List<(string Method, string Path, string? Body, string? Token)> Requests { get; } = new();
        public int LoginCount;
        public Func<int, string> TokenForLogin = n => $"tok-{n}";
        public int LeaseSeconds = 3600;
        public HashSet<string> RevokedTokens { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
        {
            var body = req.Content is null ? null : await req.Content.ReadAsStringAsync(ct);
            var token = req.Headers.TryGetValues("X-Vault-Token", out var v) ? v.First() : null;
            Requests.Add((req.Method.Method, req.RequestUri!.AbsolutePath, body, token));

            if (req.RequestUri.AbsolutePath.EndsWith("/login"))
            {
                var t = TokenForLogin(++LoginCount);
                return Json("{\"auth\":{\"client_token\":\"" + t + "\",\"lease_duration\":" + LeaseSeconds + "}}");
            }
            if (token is null || RevokedTokens.Contains(token)) return new HttpResponseMessage(HttpStatusCode.Forbidden);
            return Json("""{"data":{"data":{"password":"pw"}}}""");
        }

        private static HttpResponseMessage Json(string s) =>
            new(HttpStatusCode.OK) { Content = new StringContent(s, Encoding.UTF8, "application/json") };
    }

    private static VaultSecretStore Store(FakeVault h, VaultAuthMethod auth, TimeSpan? cacheTtl = null) =>
        new(new VaultOptions { Address = new Uri("http://vault"), Auth = auth, CacheTtl = cacheTtl ?? TimeSpan.Zero },
            new HttpClient(h));

    [Fact]
    public async Task AppRole_posts_role_and_secret_id_and_uses_returned_token()
    {
        var h = new FakeVault();
        var s = Store(h, new AppRoleAuth("rid", "sid"));

        Assert.Equal("pw", (await s.GetAsync("a/b"))["password"]);

        var login = h.Requests[0];
        Assert.Equal("/v1/auth/approle/login", login.Path);
        Assert.Contains("\"role_id\":\"rid\"", login.Body);
        Assert.Contains("\"secret_id\":\"sid\"", login.Body);
        Assert.Equal("tok-1", h.Requests[1].Token);
        Assert.Equal("/v1/secret/data/a/b", h.Requests[1].Path);
    }

    [Fact]
    public async Task Kubernetes_posts_role_and_jwt_from_file()
    {
        var jwt = Path.GetTempFileName();
        File.WriteAllText(jwt, "header.payload.sig\n");
        var h = new FakeVault();
        var s = Store(h, new KubernetesAuth("minha-app", jwt));

        await s.GetAsync("a/b");

        Assert.Equal("/v1/auth/kubernetes/login", h.Requests[0].Path);
        Assert.Contains("\"role\":\"minha-app\"", h.Requests[0].Body);
        Assert.Contains("\"jwt\":\"header.payload.sig\"", h.Requests[0].Body); // sem a quebra de linha
    }

    [Fact]
    public async Task Kubernetes_without_jwt_file_explains_the_problem()
    {
        var s = Store(new FakeVault(), new KubernetesAuth("r", "/nao/existe"));
        var ex = await Assert.ThrowsAsync<FileNotFoundException>(() => s.GetAsync("a/b"));
        Assert.Contains("pod", ex.Message);
    }

    [Fact]
    public async Task Token_is_reused_across_reads()
    {
        var h = new FakeVault();
        var s = Store(h, new AppRoleAuth("r", "s"));
        await s.GetAsync("a/1");
        await s.GetAsync("a/2");
        Assert.Equal(1, h.LoginCount);
    }

    [Fact]
    public async Task Expiring_token_triggers_new_login()
    {
        var h = new FakeVault { LeaseSeconds = 1 }; // menor que a margem de renovação (30s)
        var s = Store(h, new AppRoleAuth("r", "s"));
        await s.GetAsync("a/1");
        await s.GetAsync("a/2");
        Assert.Equal(2, h.LoginCount);
    }

    [Fact]
    public async Task Revoked_token_gets_one_relogin_and_retry()
    {
        var h = new FakeVault();
        h.RevokedTokens.Add("tok-1");
        var s = Store(h, new AppRoleAuth("r", "s"));

        Assert.Equal("pw", (await s.GetAsync("a/b"))["password"]);
        Assert.Equal(2, h.LoginCount);
    }

    [Fact]
    public async Task Permanent_403_fails_after_a_single_retry()
    {
        var h = new FakeVault { TokenForLogin = _ => "sempre-revogado" };
        h.RevokedTokens.Add("sempre-revogado");
        var s = Store(h, new AppRoleAuth("r", "s"));

        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => s.GetAsync("a/b"));
        Assert.Equal(2, h.LoginCount);
    }

    [Fact]
    public async Task Failed_login_never_leaks_credentials_in_message()
    {
        var h = new HttpClient(new StubHandler(HttpStatusCode.BadRequest, """{"errors":["invalid secret id"]}"""));
        var s = new VaultSecretStore(
            new VaultOptions { Address = new Uri("http://vault"), Auth = new AppRoleAuth("rid-x", "SEGREDO-SID") }, h);

        var ex = await Assert.ThrowsAsync<UnauthorizedAccessException>(() => s.GetAsync("a/b"));
        Assert.DoesNotContain("SEGREDO-SID", ex.Message);
        Assert.Contains("invalid secret id", ex.Message);
    }

    private sealed class StubHandler(HttpStatusCode code, string body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct) =>
            Task.FromResult(new HttpResponseMessage(code) { Content = new StringContent(body) });
    }
}
