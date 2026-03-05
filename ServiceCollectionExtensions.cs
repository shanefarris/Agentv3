using Microsoft.Extensions.DependencyInjection;
using RTFMv2.Agents.Abstractions;
using RTFMv2.Agents.Agents;
using RTFMv2.Agents.Infrastructure;
using RTFMv2.Agents.Implementations.Agents;
using RTFMv2.Agents.Implementations.Tasks;
using RTFMv2.Agents.Implementations.Tools;
using RTFMv2.Agents.Manager;
using RTFMv2.Agents.Registry;
using RTFMv2.Agents.Tasks;
using RTFMv2.Agents.Tools;
using RTFMv2.Core.AI;
using RTFMv2.Core.Models;

namespace RTFMv2.Agents;

/// <summary>
/// Extension methods to register RTFMv2.Agents services with the DI container.
/// </summary>
public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Registers all RTFMv2.Agents services: infrastructure, registries, implementations, and the AgentManager.
    /// </summary>
    /// <param name="services">The service collection to register into.</param>
    /// <param name="aiSettings">AI provider settings (from RTFMv2.Core) used by the AgentManager for routing and oversight.</param>
    /// <param name="logDirectory">Directory where the audit log file will be written.</param>
    /// <param name="workingDirectory">Working directory for tool execution (default: current directory).</param>
    public static IServiceCollection AddRtfmAgents(
        this IServiceCollection services,
        AiSettings aiSettings,
        string logDirectory,
        string? workingDirectory = null)
    {
        workingDirectory ??= Directory.GetCurrentDirectory();
        services.AddSingleton(aiSettings);

        // Infrastructure
        services.AddSingleton<ProcessRunner>();
        services.AddSingleton<AuditLogger>(sp =>
            new AuditLogger(sp.GetRequiredService<RTFMv2.Core.ILogManager>(), logDirectory));

        // Tools — each registered as ITool and as its concrete type for direct use
        services.AddSingleton<SeleniumLoginTool>();
        services.AddSingleton<ITool>(sp => sp.GetRequiredService<SeleniumLoginTool>());
        services.AddSingleton<SubfinderSubdomainTool>();
        services.AddSingleton<ITool>(sp => sp.GetRequiredService<SubfinderSubdomainTool>());
        services.AddSingleton<Sublist3rSubdomainTool>();
        services.AddSingleton<ITool>(sp => sp.GetRequiredService<Sublist3rSubdomainTool>());
        services.AddSingleton<DalfoxXssTool>();
        services.AddSingleton<ITool>(sp => sp.GetRequiredService<DalfoxXssTool>());
        services.AddSingleton<XsstrikeXssTool>();
        services.AddSingleton<ITool>(sp => sp.GetRequiredService<XsstrikeXssTool>());
        services.AddSingleton<HeaderOsFingerprintTool>();
        services.AddSingleton<ITool>(sp => sp.GetRequiredService<HeaderOsFingerprintTool>());
        services.AddSingleton<HttpLfiProbeTool>();
        services.AddSingleton<ITool>(sp => sp.GetRequiredService<HttpLfiProbeTool>());
        services.AddSingleton<WfuzzParameterFuzzTool>();
        services.AddSingleton<ITool>(sp => sp.GetRequiredService<WfuzzParameterFuzzTool>());
        services.AddSingleton<FfufParameterFuzzTool>();
        services.AddSingleton<ITool>(sp => sp.GetRequiredService<FfufParameterFuzzTool>());
        services.AddSingleton<CurlFileUploadTool>();
        services.AddSingleton<ITool>(sp => sp.GetRequiredService<CurlFileUploadTool>());

        // Tasks — each registered as ITask and as its concrete type
        services.AddSingleton<LoginTask>();
        services.AddSingleton<ITask>(sp => sp.GetRequiredService<LoginTask>());
        services.AddSingleton<SubdomainEnumerationTask>();
        services.AddSingleton<ITask>(sp => sp.GetRequiredService<SubdomainEnumerationTask>());
        services.AddSingleton<XssTask>();
        services.AddSingleton<ITask>(sp => sp.GetRequiredService<XssTask>());
        services.AddSingleton<DetectOsTask>();
        services.AddSingleton<ITask>(sp => sp.GetRequiredService<DetectOsTask>());
        services.AddSingleton<LfiTask>();
        services.AddSingleton<ITask>(sp => sp.GetRequiredService<LfiTask>());
        services.AddSingleton<ParameterFuzzingTask>();
        services.AddSingleton<ITask>(sp => sp.GetRequiredService<ParameterFuzzingTask>());
        services.AddSingleton<FileUploadTask>();
        services.AddSingleton<ITask>(sp => sp.GetRequiredService<FileUploadTask>());

        // Agents — each registered as IAgent and as its concrete type
        services.AddSingleton<WebUIAgent>();
        services.AddSingleton<IAgent>(sp => sp.GetRequiredService<WebUIAgent>());

        // Registries — collect all registered implementations
        services.AddSingleton<ToolRegistry>(sp =>
            new ToolRegistry(sp.GetServices<ITool>()));
        services.AddSingleton<TaskRegistry>(sp =>
            new TaskRegistry(sp.GetServices<ITask>()));
        services.AddSingleton<AgentRegistry>(sp =>
            new AgentRegistry(sp.GetServices<IAgent>()));

        // Agent Manager
        services.AddSingleton<IAgentManager>(sp =>
            new AgentManager(
                sp.GetRequiredService<AgentRegistry>(),
                sp.GetRequiredService<AuditLogger>(),
                sp.GetRequiredService<IAiManager>(),
                aiSettings,
                workingDirectory));

        return services;
    }
}
