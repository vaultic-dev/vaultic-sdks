/** Base class for everything the SDK throws. Messages never contain secret values. */
export class VaulticError extends Error {
  readonly status?: number;
  readonly details?: Record<string, unknown>;
  constructor(message: string, status?: number, details?: Record<string, unknown>) {
    super(message);
    this.name = new.target.name;
    this.status = status;
    this.details = details;
  }
}

export class NotFoundError extends VaulticError {}
export class ForbiddenError extends VaulticError {}
export class AuthenticationError extends VaulticError {}
/** 410: the previous value's grace window expired (or it was never rotated). */
export class GoneError extends VaulticError {}
/** 403 with `requiredPlan` — the feature needs a higher plan. */
export class PlanUpgradeRequiredError extends VaulticError {}
export class NetworkError extends VaulticError {}

export function errorFromResponse(status: number, body: unknown): VaulticError {
  const { error, ...details } = (body && typeof body === "object" ? body : {}) as Record<string, unknown>;
  const message = typeof error === "string" ? error : `Request failed with status ${status}`;
  const d = Object.keys(details).length ? details : undefined;
  if (status === 404) return new NotFoundError(message, status, d);
  if (status === 410) return new GoneError(message, status, d);
  if (status === 401) return new AuthenticationError(message, status, d);
  if (status === 403) {
    return d && "requiredPlan" in d
      ? new PlanUpgradeRequiredError(message, status, d)
      : new ForbiddenError(message, status, d);
  }
  return new VaulticError(message, status, d);
}
