import { bindings, defineConfig, exports } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

export default defineConfig({
	accountId: "b163e9282abdc8f23953f546acfe01dd",
	worker: {
		name: "nexv-relay",
		compatibilityDate: "2026-12-18",
		compatibilityFlags: ["nodejs_compat"],
		entrypoint,
		domains: ["relay.rfaturriza.my.id"],
		observability: {
			enabled: true,
			redactQueryString: true,
			logs: {
				enabled: true,
				headSamplingRate: 1,
			},
			traces: {
				enabled: true,
				headSamplingRate: 0.1,
			},
		},
		env: {
			RATE_LIMITER: bindings.rateLimit({
				namespace: "1001",
				simple: {
					limit: 120,
					period: 60,
				},
			}),
			RELAY_TIER: bindings.text("free"),
			MAX_PACKET_BYTES: bindings.text("4194304"),
			MAX_COMMITS_PER_SCOPE: bindings.text("250"),
			MAX_STORAGE_BYTES_PER_SCOPE: bindings.text("5242880"),
			MAX_INVITATIONS_PER_SCOPE: bindings.text("64"),
			MAX_SEEN_NONCES_PER_SCOPE: bindings.text("10000"),
			ENTITLEMENTS_DB: bindings.d1({
				id: "6858d2d6-7156-4a6a-a097-3dee3076fb34",
				name: "nexv-relay-entitlements",
			}),
		},
		exports: {
			RelayScope: exports.durableObject({ storage: "sqlite" }),
		},
	},
});
