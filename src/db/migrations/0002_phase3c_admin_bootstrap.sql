CREATE TABLE "admin_bootstrap_tokens" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"token_hash" text NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"consumed_at" timestamp with time zone,
	"consumed_by_user_id" uuid,
	"environment" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "admin_bootstrap_tokens_token_hash_unique" UNIQUE("token_hash"),
	CONSTRAINT "admin_bootstrap_tokens_hash_format_check" CHECK ("admin_bootstrap_tokens"."token_hash" ~ '^[0-9a-f]{64}$'),
	CONSTRAINT "admin_bootstrap_tokens_env_check" CHECK ("admin_bootstrap_tokens"."environment" IN ('development', 'staging', 'production')),
	CONSTRAINT "admin_bootstrap_tokens_expiry_check" CHECK ("admin_bootstrap_tokens"."expires_at" > "admin_bootstrap_tokens"."created_at"),
	CONSTRAINT "admin_bootstrap_tokens_consumed_check" CHECK ("admin_bootstrap_tokens"."consumed_at" IS NULL OR "admin_bootstrap_tokens"."consumed_at" >= "admin_bootstrap_tokens"."created_at")
);
--> statement-breakpoint
CREATE TABLE "system_initialization" (
	"key" text PRIMARY KEY NOT NULL,
	"completed_at" timestamp with time zone DEFAULT now() NOT NULL,
	"completed_by_user_id" uuid,
	"environment" text NOT NULL,
	CONSTRAINT "system_initialization_key_check" CHECK ("system_initialization"."key" = 'initial_super_admin'),
	CONSTRAINT "system_initialization_env_check" CHECK ("system_initialization"."environment" IN ('development', 'staging', 'production'))
);
--> statement-breakpoint
ALTER TABLE "admin_bootstrap_tokens" ADD CONSTRAINT "admin_bootstrap_tokens_consumed_by_user_id_users_id_fk" FOREIGN KEY ("consumed_by_user_id") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "system_initialization" ADD CONSTRAINT "system_initialization_completed_by_user_id_users_id_fk" FOREIGN KEY ("completed_by_user_id") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "admin_bootstrap_tokens_active_expiry_idx" ON "admin_bootstrap_tokens" USING btree ("expires_at") WHERE "admin_bootstrap_tokens"."consumed_at" IS NULL;