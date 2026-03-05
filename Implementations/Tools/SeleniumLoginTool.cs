using System.Net;
using OpenQA.Selenium;
using OpenQA.Selenium.Firefox;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Models;
using RTFMv2.Agents.Models.Enums;
using RTFMv2.Agents.Tools;

namespace RTFMv2.Agents.Implementations.Tools;

/// <summary>
/// Executes a login attempt against a web application using Selenium with Firefox/GeckoDriver.
/// Uses headless Firefox to navigate to the target URL, locate login form fields, submit credentials,
/// and capture post-login state (cookies, headers, page HTML).
///
/// Reference implementation: AiLab/AiLab.Tools.SeleniumLogin/SeleniumLoginTool.cs
/// </summary>
public sealed class SeleniumLoginTool : ToolBase
{
    private const int PostSubmitWaitMs = 1500;
    private const int MaxHtmlLength = 20_000;
    private const int VerificationBodyMaxLength = 8_000;

    private static readonly HttpClient VerificationClient = new(new HttpClientHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate
    })
    {
        Timeout = TimeSpan.FromSeconds(15)
    };

    public SeleniumLoginTool(AuditLogger logger, ProcessRunner processRunner)
        : base(logger, processRunner) { }

    public override ToolMetadata Metadata => new(
        ToolId: "selenium-login-tool",
        Name: "Selenium GeckoDriver Login Tool",
        Category: "authentication",
        Description: "Performs headless Firefox-based login using Selenium. Captures cookies, headers, and post-login HTML.",
        SupportedPlatforms: ["Windows", "Linux"],
        Impact: ImpactLevel.ActiveLow,
        InputsSchema: new Dictionary<string, ParameterSchema>
        {
            ["url"] = new("string", "Absolute URL of the login page.", true),
            ["username"] = new("string", "Username to authenticate with.", true),
            ["password"] = new("string", "Password to authenticate with.", true)
        },
        OutputsSchema: new Dictionary<string, string>
        {
            ["browserCookies"] = "All browser cookies after login in name=value format.",
            ["postLoginUrl"] = "URL navigated to after login.",
            ["postLoginHtml"] = "Page source after login (truncated).",
            ["authVerificationResult"] = "Strict auth verification result: passed/failed."
        },
        CommandTemplates: [
            new CommandTemplate(
                "default",
                "Standard headless login",
                "Firefox headless + form field detection + submit",
                "firefox --headless {url}",
                new Dictionary<string, string>())
        ]);

    public override Task<ToolRunResult> DryRunAsync(ToolRunRequest request, CancellationToken cancellationToken = default)
    {
        TryGetInput(request, "url", out var url);
        TryGetInput(request, "username", out var user);
        var description = $"[DRY-RUN] Would launch headless Firefox and attempt login to '{url}' as user '{user}'.";
        var result = new ToolRunResult(
            Metadata.ToolId,
            ToolRunStatus.Success,
            [EvidenceArtifact.FromInlineData(ArtifactType.RawLog, "Dry-run description", description)],
            description, null, null, [], [], ["default"],
            DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, request.CorrelationIds);
        return Task.FromResult(result);
    }

    protected override Task<ToolRunResult> ExecuteCoreAsync(
        ToolRunRequest request,
        AgentContext context,
        CorrelationIds ids,
        CancellationToken cancellationToken)
    {
        var startedAt = DateTimeOffset.UtcNow;

        if (!TryGetInput(request, "url", out var url) ||
            !TryGetInput(request, "username", out var username) ||
            !TryGetInput(request, "password", out var password))
        {
            return Task.FromResult(BuildFailure(
                ToolRunStatus.Failed,
                "Missing required inputs: url, username, password.",
                string.Empty, ids, startedAt));
        }

        if (!Uri.TryCreate(url, UriKind.Absolute, out var targetUri))
        {
            return Task.FromResult(BuildFailure(
                ToolRunStatus.Failed,
                $"Invalid URL: {url}",
                string.Empty, ids, startedAt));
        }

        Logger.Info($"SeleniumLoginTool: navigating to {url}", ids);
        return Task.FromResult(RunSelenium(targetUri, username, password, ids, startedAt));
    }

    private ToolRunResult RunSelenium(
        Uri targetUri,
        string username,
        string password,
        CorrelationIds ids,
        DateTimeOffset startedAt)
    {
        try
        {
            var options = new FirefoxOptions();
            options.AddArgument("--headless");

            using var driver = new FirefoxDriver(options);
            var beforeUrl = targetUri.AbsoluteUri;

            driver.Navigate().GoToUrl(targetUri);
            beforeUrl = driver.Url;

            var usernameField = FindFirst(driver, UsernameSelectors);
            var passwordField = FindFirst(driver, PasswordSelectors);

            if (usernameField is null || passwordField is null)
            {
                return BuildFailure(
                    ToolRunStatus.Failed,
                    "Could not locate username or password fields on the login page.",
                    $"URL attempted: {driver.Url}", ids, startedAt,
                    "Login form not detected. Page may require JavaScript rendering or fields use non-standard selectors.");
            }

            usernameField.Clear();
            usernameField.SendKeys(username);
            passwordField.Clear();
            passwordField.SendKeys(password);

            var submitButton = FindFirst(driver, SubmitSelectors);
            if (submitButton is not null)
            {
                submitButton.Click();
            }
            else
            {
                passwordField.SendKeys(Keys.Enter);
            }

            Thread.Sleep(PostSubmitWaitMs);

            var afterUrl = driver.Url;
            var pageSource = driver.PageSource;
            var likelySuccess = IsLikelyLoginSuccess(pageSource, beforeUrl, afterUrl);
            var cookieStore = driver.Manage().Cookies.AllCookies;
            var browserCookies = FormatCookies(cookieStore);
            var verification = VerifyAuthenticatedSession(targetUri, afterUrl, pageSource, cookieStore);

            if (!verification.Success)
            {
                var failureEvidence = new List<EvidenceArtifact>
                {
                    EvidenceArtifact.FromInlineData(ArtifactType.Cookie, "Browser cookies post-submit", browserCookies),
                    EvidenceArtifact.FromInlineData(ArtifactType.Html, "Post-submit page", Truncate(pageSource, MaxHtmlLength))
                };

                var rawOutput =
                    $"Before: {beforeUrl} | After: {afterUrl}\n" +
                    $"Heuristic success: {likelySuccess}\n" +
                    $"Verification URL: {verification.VerifiedUrl ?? "(none)"}\n" +
                    $"Verification reason: {verification.Reason}\n" +
                    $"Verification detail: {verification.Detail ?? "(none)"}";

                return new ToolRunResult(
                    Metadata.ToolId,
                    ToolRunStatus.Failed,
                    failureEvidence,
                    rawOutput,
                    new Dictionary<string, string>
                    {
                        ["postLoginUrl"] = afterUrl,
                        ["cookieCount"] = cookieStore.Count.ToString(),
                        ["authVerificationResult"] = "failed"
                    },
                    new ToolRunError(
                        "AuthVerificationFailed",
                        $"Login verification failed: {verification.Reason}",
                        verification.Detail),
                    [],
                    [],
                    [],
                    startedAt,
                    DateTimeOffset.UtcNow,
                    ids);
            }

            Logger.Info($"SeleniumLoginTool: login succeeded. Post-login URL: {afterUrl}", ids);

            var successEvidence = new List<EvidenceArtifact>
            {
                EvidenceArtifact.FromInlineData(ArtifactType.Cookie, "Browser cookies post-login", browserCookies),
                EvidenceArtifact.FromInlineData(ArtifactType.Html, "Post-login page HTML", Truncate(pageSource, MaxHtmlLength)),
            };

            var contextPatches = BuildContextPatches(cookieStore, afterUrl);
            var parsedData = new Dictionary<string, string>
            {
                ["postLoginUrl"] = afterUrl,
                ["cookieCount"] = cookieStore.Count.ToString(),
                ["authVerificationResult"] = "passed"
            };

            return BuildSuccess(
                successEvidence,
                $"Login succeeded. Post-login URL: {afterUrl}. Captured {cookieStore.Count} cookie(s).",
                parsedData,
                contextPatches,
                ["Proceed to authenticated crawl or parameter investigation."],
                ids,
                startedAt);
        }
        catch (Exception ex)
        {
            Logger.Error("SeleniumLoginTool: unhandled Selenium exception.", ids, ex);
            return BuildFailure(ToolRunStatus.Failed,
                $"Selenium exception: {ex.Message}",
                string.Empty, ids, startedAt, ex.InnerException?.Message);
        }
    }

    private static IReadOnlyList<ContextPatch> BuildContextPatches(
        IReadOnlyCollection<OpenQA.Selenium.Cookie> cookies,
        string postLoginUrl)
    {
        var patches = new List<ContextPatch>
        {
            ContextPatch.Set("is_authenticated", "true"),
            ContextPatch.Set("post_login_url", postLoginUrl)
        };

        var allCookies = string.Join("\n", cookies.Select(c => $"{c.Name}={c.Value}"));
        if (!string.IsNullOrWhiteSpace(allCookies))
        {
            patches.Add(ContextPatch.Set("auth_cookies", allCookies));
        }

        return patches;
    }

    private static bool IsLikelyLoginSuccess(string pageSource, string beforeUrl, string afterUrl)
    {
        if (!string.IsNullOrWhiteSpace(pageSource))
        {
            var lowerSource = pageSource.ToLowerInvariant();

            // Positive signals: post-login pages commonly contain these
            var successIndicators = new[] { "logout", "log out", "sign out", "signout", "dashboard", "welcome", "my account", "profile" };
            if (successIndicators.Any(indicator => lowerSource.Contains(indicator, StringComparison.Ordinal)))
            {
                return true;
            }

            // Negative signals: explicit failure messages
            var failureIndicators = new[] { "invalid password", "incorrect password", "login failed",
                "authentication failed", "wrong password", "invalid credentials", "access denied",
                "username or password", "invalid username" };
            if (failureIndicators.Any(indicator => lowerSource.Contains(indicator, StringComparison.Ordinal)))
            {
                return false;
            }
        }

        // Fall back to URL change as the final signal
        return !string.Equals(beforeUrl, afterUrl, StringComparison.OrdinalIgnoreCase);
    }

    private static string FormatCookies(IReadOnlyCollection<OpenQA.Selenium.Cookie> cookies) =>
        string.Join("\n", cookies.Select(c => $"{c.Name}={c.Value}"));

    private static AuthVerificationResult VerifyAuthenticatedSession(
        Uri targetUri,
        string afterUrl,
        string postSubmitHtml,
        IReadOnlyCollection<OpenQA.Selenium.Cookie> cookies)
    {
        if (cookies.Count == 0)
            return new AuthVerificationResult(false, "No cookies were captured after submit.", null, afterUrl);

        var cookieHeader = string.Join("; ", cookies.Select(c => $"{c.Name}={c.Value}"));
        var verificationTargets = BuildVerificationTargets(targetUri, afterUrl);
        string? lastReason = null;
        string? lastDetail = null;
        string? lastUrl = null;

        foreach (var verificationTarget in verificationTargets)
        {
            lastUrl = verificationTarget;
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, verificationTarget);
                request.Headers.TryAddWithoutValidation("Cookie", cookieHeader);

                using var response = VerificationClient.Send(request);
                var location = response.Headers.Location?.ToString() ?? string.Empty;
                var body = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();

                if (LooksLikeAuthRedirect(response.StatusCode, location))
                {
                    lastReason = $"Redirected to login endpoint ({location}).";
                    lastDetail = $"status={(int)response.StatusCode}";
                    continue;
                }

                if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
                {
                    lastReason = $"Endpoint rejected authenticated request with {(int)response.StatusCode}.";
                    lastDetail = response.ReasonPhrase;
                    continue;
                }

                if (LooksLikeLoginForm(body))
                {
                    lastReason = "Response body still appears to be a login page.";
                    lastDetail = $"status={(int)response.StatusCode}";
                    continue;
                }

                if ((int)response.StatusCode >= 200 && (int)response.StatusCode < 400)
                    return new AuthVerificationResult(true, "Authenticated content confirmed.", null, verificationTarget);

                lastReason = $"Unexpected verification status {(int)response.StatusCode}.";
                lastDetail = response.ReasonPhrase;
            }
            catch (Exception ex)
            {
                lastReason = "Verification request threw an exception.";
                lastDetail = ex.Message;
            }
        }

        if (LooksLikeLoginForm(postSubmitHtml))
        {
            return new AuthVerificationResult(
                false,
                "Post-submit page appears to be login content.",
                Truncate(postSubmitHtml, VerificationBodyMaxLength),
                lastUrl ?? afterUrl);
        }

        return new AuthVerificationResult(
            false,
            lastReason ?? "Authenticated content could not be confirmed.",
            lastDetail,
            lastUrl ?? afterUrl);
    }

    private static IReadOnlyList<string> BuildVerificationTargets(Uri targetUri, string afterUrl)
    {
        var urls = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void Add(string? candidate)
        {
            if (string.IsNullOrWhiteSpace(candidate))
                return;
            if (!Uri.TryCreate(candidate, UriKind.Absolute, out var uri))
                return;
            if (!seen.Add(uri.AbsoluteUri))
                return;
            urls.Add(uri.AbsoluteUri);
        }

        Add(afterUrl);
        Add(targetUri.AbsoluteUri);
        return urls;
    }

    private static bool LooksLikeAuthRedirect(HttpStatusCode statusCode, string location)
    {
        if ((int)statusCode is < 300 or >= 400)
            return false;
        if (string.IsNullOrWhiteSpace(location))
            return false;
        return LooksLikeLoginPath(location);
    }

    private static bool LooksLikeLoginPath(string text)
    {
        var lower = text.ToLowerInvariant();
        return lower.Contains("login", StringComparison.Ordinal) ||
               lower.Contains("signin", StringComparison.Ordinal) ||
               lower.Contains("logon", StringComparison.Ordinal) ||
               lower.Contains("returnurl", StringComparison.Ordinal) ||
               lower.Contains("auth", StringComparison.Ordinal);
    }

    private static bool LooksLikeLoginForm(string html)
    {
        if (string.IsNullOrWhiteSpace(html))
            return false;

        var lowered = html.ToLowerInvariant();
        var signals = 0;

        if (lowered.Contains("type=\"password\"", StringComparison.Ordinal) ||
            lowered.Contains("type='password'", StringComparison.Ordinal))
            signals++;
        if (lowered.Contains("name=\"username\"", StringComparison.Ordinal) ||
            lowered.Contains("name='username'", StringComparison.Ordinal) ||
            lowered.Contains("user name", StringComparison.Ordinal))
            signals++;
        if (lowered.Contains("name=\"password\"", StringComparison.Ordinal) ||
            lowered.Contains("name='password'", StringComparison.Ordinal))
            signals++;
        if (lowered.Contains("login", StringComparison.Ordinal) ||
            lowered.Contains("sign in", StringComparison.Ordinal) ||
            lowered.Contains("log in", StringComparison.Ordinal))
            signals++;

        return signals >= 2;
    }

    private static IWebElement? FindFirst(IWebDriver driver, IReadOnlyList<By> selectors)
    {
        foreach (var selector in selectors)
        {
            try
            {
                var elements = driver.FindElements(selector);
                // Prefer a displayed+enabled element; fall back to any match so that
                // non-standard forms (e.g., hidden-by-CSS inputs) are still found.
                var el = elements.FirstOrDefault(e => e.Displayed && e.Enabled)
                      ?? elements.FirstOrDefault();
                if (el is not null) return el;
            }
            catch
            {
                // Try next selector
            }
        }
        return null;
    }

    private static string Truncate(string value, int maxLength) =>
        value.Length <= maxLength ? value : value[..maxLength] + "... [truncated]";

    private static readonly IReadOnlyList<By> UsernameSelectors =
    [
        By.CssSelector("input[type='email']"),
        By.CssSelector("input[name='username']"),
        By.CssSelector("input[name='email']"),
        By.CssSelector("input[id='username']"),
        By.CssSelector("input[id='email']"),
        By.CssSelector("input[placeholder*='username' i]"),
        By.CssSelector("input[placeholder*='email' i]"),
        By.CssSelector("input[type='text']")
    ];

    private static readonly IReadOnlyList<By> PasswordSelectors =
    [
        By.CssSelector("input[type='password']"),
        By.CssSelector("input[name='password']"),
        By.CssSelector("input[id='password']"),
        By.CssSelector("input[placeholder*='password' i]")
    ];

    private static readonly IReadOnlyList<By> SubmitSelectors =
    [
        By.CssSelector("button[type='submit']"),
        By.CssSelector("input[type='submit']"),
        By.CssSelector("button[class*='login' i]"),
        By.CssSelector("button[class*='signin' i]"),
        By.CssSelector("button[id*='login' i]"),
        By.CssSelector("button[id*='submit' i]")
    ];

    private sealed record AuthVerificationResult(
        bool Success,
        string Reason,
        string? Detail,
        string? VerifiedUrl);
}
