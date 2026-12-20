import type { Context } from "hono";

import { errorMessage } from "../../shared/format.ts";
import type { AppBindings } from "../app.ts";
import { deletePrScope } from "../db.ts";
import { verifyWebhookSignature } from "../github.ts";
import { log } from "../log.ts";
import { invalidateNarInfoCache } from "./cache.ts";

const decoder = new TextDecoder();

interface PullRequestWebhook {
  action?: unknown;
  repository?: { name?: unknown; owner?: { id?: unknown } };
  pull_request?: { number?: unknown };
}

export async function handleWebhook(
  c: Context<AppBindings>,
): Promise<Response> {
  const config = c.get("config");
  if (!config.webhookSecret) {
    return c.text("webhooks not enabled", 404);
  }
  const sigHeader = c.req.header("x-hub-signature-256");
  if (!sigHeader) {
    return c.text("missing webhook signature", 401);
  }

  const rawBody = await c.req.arrayBuffer();
  if (
    !(await verifyWebhookSignature(config.webhookSecret, sigHeader, rawBody))
  ) {
    log.warn("rejected GitHub webhook with invalid signature");

    return c.text("invalid webhook signature", 401);
  }
  if (c.req.header("x-github-event") !== "pull_request") {
    return c.body(null, 204);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(decoder.decode(rawBody));
  } catch (error) {
    return c.text(`invalid webhook JSON: ${errorMessage(error)}`, 400);
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return c.text("invalid webhook payload", 400);
  }

  const payload = parsed as PullRequestWebhook;
  if (payload.action === "closed") {
    const repoName = payload.repository?.name;
    const ownerId = payload.repository?.owner?.id;
    const prNumber = payload.pull_request?.number;
    if (
      typeof repoName !== "string" ||
      !repoName ||
      typeof ownerId !== "number" ||
      !Number.isSafeInteger(ownerId) ||
      typeof prNumber !== "number" ||
      !Number.isSafeInteger(prNumber) ||
      prNumber <= 0
    ) {
      return c.text("invalid pull_request closed payload", 400);
    }

    const owner = config.ownersByGithubId.get(ownerId);
    if (owner) {
      const removed = await deletePrScope(
        c.get("db"),
        owner.name,
        repoName,
        prNumber,
      );
      invalidateNarInfoCache(c, removed);
      log.info("cleaned PR overlay on pull_request closed webhook", {
        owner: owner.name,
        repo: repoName,
        pr: prNumber,
        removed: removed.length,
      });
    }
  }

  return c.body(null, 204);
}
