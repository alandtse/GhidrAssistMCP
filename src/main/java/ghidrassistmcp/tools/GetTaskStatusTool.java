/*
 * MCP tool for getting task status.
 */
package ghidrassistmcp.tools;

import ghidra.program.model.listing.Program;
import ghidrassistmcp.GhidrAssistMCPBackend;
import ghidrassistmcp.McpTool;
import ghidrassistmcp.tasks.McpTask;
import io.modelcontextprotocol.spec.McpSchema;
import java.util.List;
import java.util.Map;

/**
 * MCP tool that gets the status of an async task or retrieves its result.
 */
public class GetTaskStatusTool implements McpTool {

    @Override
    public String getName() {
        return "get_task_status";
    }

    @Override
    public String getDescription() {
        return "Get the status of an async task, or retrieve its result if completed";
    }

    /** Upper bound on one blocking wait, so a status call never holds a request open for long. */
    static final int MAX_WAIT_SECONDS = 60;

    @Override
    public McpSchema.JsonSchema getInputSchema() {
        return new McpSchema.JsonSchema(
            "object",
            Map.of(
                "task_id",
                new McpSchema.JsonSchema("string", null, null, null, null, null),
                "wait_seconds",
                Map.of(
                    "type",
                    "integer",
                    "minimum",
                    0,
                    "maximum",
                    MAX_WAIT_SECONDS,
                    "description",
                    "Block up to this many seconds for an unfinished task to finish " +
                        "before answering, instead of polling repeatedly. Default 0 returns immediately."
                )
            ),
            List.of("task_id"),
            null,
            null,
            null
        );
    }

    @Override
    public McpSchema.CallToolResult execute(Map<String, Object> arguments, Program currentProgram) {
        return McpSchema.CallToolResult.builder()
            .addTextContent("Task status requires backend reference. Use execute with backend parameter.")
            .build();
    }

    @Override
    public McpSchema.CallToolResult execute(
        Map<String, Object> arguments,
        Program currentProgram,
        GhidrAssistMCPBackend backend
    ) {
        String taskId = (String) arguments.get("task_id");

        if (taskId == null || taskId.trim().isEmpty()) {
            return McpSchema.CallToolResult.builder()
                .isError(true)
                .addTextContent("task_id parameter is required")
                .build();
        }

        var taskManager = backend.getTaskManager();
        if (taskManager == null) {
            return McpSchema.CallToolResult.builder()
                .isError(true)
                .addTextContent("Task manager not available")
                .build();
        }

        McpTask task = taskManager.getTask(taskId);
        if (task == null) {
            return McpSchema.CallToolResult.builder()
                .isError(true)
                .addTextContent("Task not found: " + taskId)
                .build();
        }

        int waitSeconds =
            arguments.get("wait_seconds") instanceof Number n
                ? Math.max(0, Math.min(MAX_WAIT_SECONDS, n.intValue()))
                : 0;
        if (waitSeconds > 0 && !task.isTerminal()) {
            try {
                task.awaitCompletion(waitSeconds * 1000L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        return taskManager.getTaskResult(taskId);
    }
}
