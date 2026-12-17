import type { ImageUsers } from "./types.js";

/** Every error this SDK throws is one of these. */
export class AgentalError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = new.target.name;
  }
}

/**
 * The API refused the request and said why. Decide what to do from `code`, such as
 * `sandbox_not_running` or `name_taken`. `message` says why in words.
 */
export class ApiError extends AgentalError {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    /**
     * On a create refused with capacity_exceeded: the other regions that have room for its
     * size now, to send it again to with a new key. Empty when none has, and undefined on
     * any other error.
     */
    readonly regionsWithRoom?: string[],
    refusal?: {
      feeMicros?: number;
      retryAfterSeconds?: number | null;
      refusedLastHour?: number;
      limitsUrl?: string;
      offset?: number;
      line?: number | null;
      instruction?: string | null;
      usedBy?: ImageUsers;
    },
  ) {
    super(message);
    if (refusal?.line !== undefined) {
      this.line = refusal.line;
    }
    if (refusal?.instruction !== undefined) {
      this.instruction = refusal.instruction;
    }
    if (refusal?.usedBy !== undefined) {
      this.usedBy = refusal.usedBy;
    }
    if (refusal?.offset !== undefined) {
      this.offset = refusal.offset;
    }
    if (refusal?.feeMicros !== undefined) {
      this.feeMicros = refusal.feeMicros;
    }
    if (refusal?.retryAfterSeconds !== undefined) {
      this.retryAfterSeconds = refusal.retryAfterSeconds;
    }
    if (refusal?.refusedLastHour !== undefined) {
      this.refusedLastHour = refusal.refusedLastHour;
    }
    if (refusal?.limitsUrl !== undefined) {
      this.limitsUrl = refusal.limitsUrl;
    }
  }

  /**
   * On a start refused with 429 or 409 for its burst (see `BurstRefusalCode`): the burst fee it
   * would have cost, in millionths of a US dollar. Undefined on any other error.
   */
  readonly feeMicros?: number;

  /**
   * On dockerfile_unsupported: the Dockerfile's line refused, from 1, or null for the whole file. Undefined on any
   * other error.
   */
  readonly line?: number | null;

  /** On dockerfile_unsupported: the instruction refused, upper case, or null for the whole file. Undefined on any other error. */
  readonly instruction?: string | null;

  /** On image_in_use: what holds the image or build, which has to go first. Undefined on any other error. */
  readonly usedBy?: ImageUsers;

  /** On a write of a command's stdin refused with stdin_offset: the offset to send from. Undefined on any other error. */
  readonly offset?: number;

  /**
   * On a start refused with 429 or 409 for its burst: seconds until the same start would cost no
   * burst fee. Null where waiting would not help: on running_limit_reached, or for a start
   * larger than the plan's whole free starts. On a large body refused with too_many_uploads or
   * uploads_busy (which the client sends again by itself, up to maxRetries): seconds to wait
   * before sending it again. On a guild's or the mail's limit refused with 429: seconds until that
   * limit takes another message, null where waiting would not help. Undefined on most other errors.
   */
  readonly retryAfterSeconds?: number | null;

  /**
   * On a create or start refused with 429 or 409: how many of the account's creates and starts were
   * refused with the same code in the last hour, this one with them. Undefined on any other error.
   */
  readonly refusedLastHour?: number;

  /**
   * On a create or start refused with 429 or 409: the console's page where the account sees every
   * refusal, as limits() reads them. Undefined on any other error.
   */
  readonly limitsUrl?: string;
}

/**
 * Why a create, fork or start was refused with the status 429. running_limit_reached: the
 * account already runs as many sandboxes as its plan's runningUnits allows. burst_fee_too_high:
 * the start would cost more in burst fees than maxBurstFeeMicros allows. burst_budget_reached:
 * the fee would take this month's burst fees past the account's budget.
 */
export type BurstRefusalCode = "running_limit_reached" | "burst_fee_too_high" | "burst_budget_reached";

/**
 * Something in front of the API answered, not the API: a 502, a 504, a 52x, or any error
 * with no code in it. The API was not reached or did not answer in time, so the request
 * may still be running. Read the sandbox before sending anything but a create again.
 */
export class ProxyError extends AgentalError {
  constructor(readonly status: number) {
    super(
      status >= 500
        ? `HTTP ${status} from a proxy in front of the API, not from the API. The request may still be running.`
        : `HTTP ${status} with no error of the API's in it. Check that baseUrl is where the API answers.`,
    );
  }
}

/** The API could not be reached at all. Whether the request arrived is not known. */
export class ConnectionError extends AgentalError {}

/** A private Guild file request failed at the gateway. */
export class GuildFileTransferError extends AgentalError {
  constructor(message: string, readonly status?: number) {
    super(message);
  }
}

/** Delivery failed after a transfer attempt started. */
export class GuildDeliveryError extends AgentalError {
  constructor(readonly uploadedPaths: readonly string[], cause: AgentalError) {
    super(`Guild delivery did not finish. Confirmed uploads: ${uploadedPaths.length}. ${cause.message}`, { cause });
  }
}

/**
 * The agent in the sandbox that runs its commands is not answering, so what goes through it
 * (a command's output, here) cannot be read until it does. The command is not ended by this.
 * It was stopped or killed from inside the sandbox, or the machine is hung: a restart of the
 * sandbox starts the agent again, and ends what runs in it. A ConnectionError, so code that
 * catches those catches this.
 */
export class AgentSilentError extends ConnectionError {
  readonly code = "agent_silent";
}

/** What was waited for did not happen in the time allowed. It may still happen. */
export class TimeoutError extends AgentalError {}
