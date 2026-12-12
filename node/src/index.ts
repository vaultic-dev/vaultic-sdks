export { Vaultic, DEFAULT_SERVER_URL } from "./client.js";
export type { VaulticOptions, ChangeHandler, Lease, LeaseOptions } from "./client.js";
export { serviceToken, workloadIdentity, detectOidcSource } from "./auth.js";
export type { AuthProvider, WorkloadIdentityOptions } from "./auth.js";
export {
  VaulticError,
  NotFoundError,
  ForbiddenError,
  AuthenticationError,
  GoneError,
  PlanUpgradeRequiredError,
  NetworkError,
} from "./errors.js";
