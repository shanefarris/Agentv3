using RTFMv2.Agents.Models;

namespace RTFMv2.Agents.Implementations.Tasks;

internal static class AuthContextInputBuilder
{
    public static IReadOnlyDictionary<string, string> BuildAuthenticatedInputs(
        IReadOnlyDictionary<string, string> requestInputs,
        AgentContext context,
        out bool authCookiesUsed,
        out bool authHeaderUsed)
    {
        var enriched = new Dictionary<string, string>(requestInputs, StringComparer.OrdinalIgnoreCase);

        authCookiesUsed = false;
        authHeaderUsed = false;

        if (!enriched.TryGetValue("cookies", out var cookieHeader) || string.IsNullOrWhiteSpace(cookieHeader))
        {
            if (context.AuthCookies.Count > 0)
            {
                enriched["cookies"] = string.Join("; ", context.AuthCookies);
                authCookiesUsed = true;
            }
        }
        else
        {
            authCookiesUsed = true;
        }

        if (!enriched.TryGetValue("authHeader", out var authHeader) || string.IsNullOrWhiteSpace(authHeader))
        {
            if (TryGetAuthHeaderFromContext(context, out var contextAuthHeader))
            {
                enriched["authHeader"] = contextAuthHeader;
                authHeaderUsed = true;
            }
        }
        else
        {
            authHeaderUsed = true;
        }

        return enriched;
    }

    public static bool TryGetAuthHeaderFromContext(AgentContext context, out string authHeader)
    {
        foreach (var key in new[] { "auth_header", "authorization_header" })
        {
            var candidate = context.Get(key);
            if (!string.IsNullOrWhiteSpace(candidate))
            {
                authHeader = candidate.Trim();
                return true;
            }
        }

        foreach (var key in new[] { "bearer_token", "auth_token", "access_token", "jwt_token" })
        {
            var token = context.Get(key);
            if (string.IsNullOrWhiteSpace(token))
                continue;

            var trimmed = token.Trim();
            authHeader = trimmed.Contains(' ', StringComparison.Ordinal)
                ? trimmed
                : $"Bearer {trimmed}";
            return true;
        }

        authHeader = string.Empty;
        return false;
    }
}
