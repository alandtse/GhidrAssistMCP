package ghidrassistmcp;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class ToolExposureRuleTest {

    @Test
    void agenticModeExposesOnlyEnabledCoreTools() {
        assertTrue(GhidrAssistMCPBackend.isExposed("eval_python", true, true));
        assertFalse(GhidrAssistMCPBackend.isExposed("eval_python", false, true));
        assertFalse(GhidrAssistMCPBackend.isExposed("get_function_hash", true, true));
    }

    @Test
    void outsideAgenticModeEveryEnabledToolIsExposed() {
        assertTrue(GhidrAssistMCPBackend.isExposed("get_function_hash", true, false));
        assertFalse(GhidrAssistMCPBackend.isExposed("get_function_hash", false, false));
    }

    @Test
    void coreMembershipMatchesTheAgenticSet() {
        assertTrue(GhidrAssistMCPBackend.isCoreTool("save_program"));
        assertFalse(GhidrAssistMCPBackend.isCoreTool("get_function_hash"));
    }

    @Test
    void liveCatalogAgreesWithTheRule() {
        GhidrAssistMCPBackend backend = new GhidrAssistMCPBackend();
        try {
            backend.setAgenticMode(true);
            var listed = backend
                .getAvailableTools()
                .stream()
                .map(io.modelcontextprotocol.spec.McpSchema.Tool::name)
                .toList();
            backend
                .getAllTools()
                .forEach(tool ->
                    assertEquals(
                        GhidrAssistMCPBackend.isExposed(
                            tool.name(),
                            backend.getToolEnabledStates().getOrDefault(tool.name(), true),
                            true
                        ),
                        listed.contains(tool.name()),
                        tool.name()
                    )
                );
        } finally {
            backend.shutdown();
        }
    }
}
