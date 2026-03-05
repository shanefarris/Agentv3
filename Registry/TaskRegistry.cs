using RTFMv2.Agents.Abstractions;

namespace RTFMv2.Agents.Registry;

/// <summary>
/// Registry of all available Tasks. New tasks can be added without modifying
/// existing tasks (open/closed principle).
/// </summary>
public sealed class TaskRegistry
{
    private readonly Dictionary<string, ITask> _tasks = new(StringComparer.OrdinalIgnoreCase);

    public TaskRegistry(IEnumerable<ITask> tasks)
    {
        foreach (var task in tasks)
        {
            _tasks[task.Metadata.TaskId] = task;
        }
    }

    /// <summary>Returns a task by its ID, or null if not registered.</summary>
    public ITask? Get(string taskId) =>
        _tasks.TryGetValue(taskId, out var task) ? task : null;

    /// <summary>Returns all registered tasks.</summary>
    public IReadOnlyList<ITask> GetAll() => _tasks.Values.ToList();

    /// <summary>Returns tasks whose TaskId appears in the provided allowlist.</summary>
    public IReadOnlyList<ITask> GetAllowed(IReadOnlyList<string> allowedTaskIds) =>
        _tasks.Values
              .Where(t => allowedTaskIds.Contains(t.Metadata.TaskId, StringComparer.OrdinalIgnoreCase))
              .ToList();
}
