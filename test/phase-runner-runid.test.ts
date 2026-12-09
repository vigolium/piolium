import { describe, expect, it } from "vitest";
import { buildRunId } from "../extensions/piolium/modes/phase-runner.ts";

describe("buildRunId", () => {
	it("sanitizes colons in lite-mode member phase names (Windows path safety)", () => {
		const id = buildRunId("Q3:H1", "2026-12-09T22:08:35.248Z", 1);
		expect(id).toMatch(/^q3-h1-2026-12-09T22-08-35-248Z-a1-[0-9a-f]{8}$/);
		expect(id).not.toContain(":");
		expect(id).not.toContain(".");
	});

	it("lowercases plain phase names and keeps them intact", () => {
		const id = buildRunId("Q0", "audit-id", 2);
		expect(id.startsWith("q0-audit-id-a2-")).toBe(true);
	});

	it("sanitizes dots in audit ids", () => {
		const id = buildRunId("Q3", "2026.12.09", 1);
		expect(id.startsWith("q3-2026-12-09-a1-")).toBe(true);
	});
});