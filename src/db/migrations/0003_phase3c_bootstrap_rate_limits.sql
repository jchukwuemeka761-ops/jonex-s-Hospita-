CREATE TABLE "bootstrap_rate_limits" (
	"bucket_key" text PRIMARY KEY NOT NULL,
	"scope" text NOT NULL,
	"attempt_count" integer DEFAULT 0 NOT NULL,
	"window_started_at" timestamp with time zone DEFAULT now() NOT NULL,
	"blocked_until" timestamp with time zone,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "bootstrap_rate_limits_key_format_check" CHECK ("bootstrap_rate_limits"."bucket_key" ~ '^[0-9a-f]{64}$'),
	CONSTRAINT "bootstrap_rate_limits_scope_check" CHECK ("bootstrap_rate_limits"."scope" IN ('bootstrap_ip', 'bootstrap_token')),
	CONSTRAINT "bootstrap_rate_limits_attempt_non_negative" CHECK ("bootstrap_rate_limits"."attempt_count" >= 0)
);
--> statement-breakpoint
CREATE INDEX "bootstrap_rate_limits_window_idx" ON "bootstrap_rate_limits" USING btree ("window_started_at");--> statement-breakpoint
CREATE INDEX "bootstrap_rate_limits_blocked_idx" ON "bootstrap_rate_limits" USING btree ("blocked_until") WHERE "bootstrap_rate_limits"."blocked_until" IS NOT NULL;--> statement-breakpoint
CREATE INDEX "bootstrap_rate_limits_updated_idx" ON "bootstrap_rate_limits" USING btree ("updated_at");