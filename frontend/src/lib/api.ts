import {
  Alert,
  AlertListResponse,
  HealthStatus,
  InvestigationSummary,
  OverviewMetrics,
  RegisterPayload,
  RegisterResult,
  UserProfile,
} from "./types";

const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

const TOKEN_STORAGE_KEY = "sentinel_token";
const USER_STORAGE_KEY = "sentinel_user";

let cachedToken: string | null = null;

export function getAuthToken(): string | null {
  if (typeof window !== "undefined") {
    return localStorage.getItem(TOKEN_STORAGE_KEY);
  }
  return cachedToken;
}

export function setAuthToken(token: string | null) {
  if (typeof window !== "undefined") {
    if (token) {
      localStorage.setItem(TOKEN_STORAGE_KEY, token);
    } else {
      localStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  }
  cachedToken = token;
}

export function getStoredUser(): UserProfile | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = localStorage.getItem(USER_STORAGE_KEY);
    return raw ? (JSON.parse(raw) as UserProfile) : null;
  } catch {
    return null;
  }
}

export function setStoredUser(user: UserProfile | null) {
  if (typeof window !== "undefined") {
    if (user) {
      localStorage.setItem(USER_STORAGE_KEY, JSON.stringify(user));
    } else {
      localStorage.removeItem(USER_STORAGE_KEY);
    }
  }
}

export function clearAuthSession() {
  const hadToken = Boolean(getAuthToken());
  setAuthToken(null);
  setStoredUser(null);
  if (hadToken && typeof window !== "undefined") {
    window.dispatchEvent(new Event("sentinel:auth-changed"));
  }
}

function extractApiError(data: any, fallback: string): string {
  if (!data) return fallback;
  if (typeof data.detail === "string") return data.detail;
  if (Array.isArray(data.detail) && data.detail.length > 0) {
    return data.detail[0]?.msg || fallback;
  }
  if (Array.isArray(data.details) && data.details.length > 0) {
    return data.details[0]?.msg || fallback;
  }
  if (typeof data.message === "string") return data.message;
  return fallback;
}

export async function loginUser(
  identifier: string,
  password: string
): Promise<{
  ok: boolean;
  user?: UserProfile;
  error?: string;
  needsVerification?: boolean;
}> {
  try {
    const res = await fetch(`${API_BASE_URL}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identifier, password }),
    });
    const data = await res.json();
    if (!res.ok) {
      const errorMsg = extractApiError(data, "Sign-in failed.");
      const needsVerification =
        res.status === 403 && errorMsg.toLowerCase().includes("verify your gmail");
      return { ok: false, error: errorMsg, needsVerification };
    }
    setAuthToken(data.access_token);
    setStoredUser(data.user);
    if (typeof window !== "undefined") {
      window.dispatchEvent(new Event("sentinel:auth-changed"));
    }
    return { ok: true, user: data.user };
  } catch (err: any) {
    return {
      ok: false,
      error: err.message || "Could not connect to the server.",
    };
  }
}

export async function registerUser(
  payload: RegisterPayload
): Promise<{ ok: boolean; data?: RegisterResult; error?: string }> {
  try {
    const res = await fetch(`${API_BASE_URL}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) {
      return {
        ok: false,
        error: extractApiError(data, "Could not create account."),
      };
    }
    return { ok: true, data };
  } catch (err: any) {
    return {
      ok: false,
      error: err.message || "Could not connect to the server.",
    };
  }
}

export async function verifyGmailCode(
  email: string,
  code: string
): Promise<{ ok: boolean; message?: string; error?: string }> {
  try {
    const res = await fetch(`${API_BASE_URL}/api/auth/verify-gmail`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, code }),
    });
    const data = await res.json();
    if (!res.ok) {
      return {
        ok: false,
        error: extractApiError(data, "Verification failed."),
      };
    }
    return { ok: true, message: data.message };
  } catch (err: any) {
    return {
      ok: false,
      error: err.message || "Could not connect to the server.",
    };
  }
}

export async function resendGmailCode(
  email: string
): Promise<{ ok: boolean; data?: RegisterResult; error?: string }> {
  try {
    const res = await fetch(`${API_BASE_URL}/api/auth/resend-verification`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email }),
    });
    const data = await res.json();
    if (!res.ok) {
      return {
        ok: false,
        error: extractApiError(data, "Could not resend code."),
      };
    }
    return { ok: true, data };
  } catch (err: any) {
    return {
      ok: false,
      error: err.message || "Could not connect to the server.",
    };
  }
}

export async function fetchCurrentUser(): Promise<UserProfile | null> {
  const token = getAuthToken();
  if (!token) return null;
  try {
    const res = await fetch(`${API_BASE_URL}/api/auth/me`, {
      headers: { Authorization: `Bearer ${token}` },
      cache: "no-store",
    });
    if (!res.ok) {
      if (res.status === 401 || res.status === 403) {
        clearAuthSession();
      }
      return null;
    }
    const profile: UserProfile = await res.json();
    setStoredUser(profile);
    return profile;
  } catch {
    return null;
  }
}

async function fetchWithAuth(url: string, options: RequestInit = {}): Promise<Response> {
  const token = getAuthToken();
  if (!token) {
    if (
      typeof window !== "undefined" &&
      !window.location.pathname.startsWith("/login") &&
      !window.location.pathname.startsWith("/register")
    ) {
      window.location.replace("/login");
    }
    return new Response(JSON.stringify({ detail: "Not signed in" }), {
      status: 401,
      headers: { "Content-Type": "application/json" },
    });
  }

  const headers = new Headers(options.headers || {});
  headers.set("Authorization", `Bearer ${token}`);

  const res = await fetch(url, { ...options, headers });

  if (res.status === 401 && typeof window !== "undefined") {
    clearAuthSession();
    if (
      !window.location.pathname.startsWith("/login") &&
      !window.location.pathname.startsWith("/register")
    ) {
      window.location.replace("/login");
    }
  }
  return res;
}

export async function fetchHealth(): Promise<HealthStatus | null> {
  try {
    const res = await fetch(`${API_BASE_URL}/api/health`, {
      cache: "no-store",
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

export async function fetchOverview(): Promise<OverviewMetrics> {
  try {
    const res = await fetchWithAuth(`${API_BASE_URL}/api/overview`, {
      cache: "no-store",
    });
    if (!res.ok) {
      throw new Error(`Failed to fetch overview metrics: ${res.statusText}`);
    }
    return await res.json();
  } catch (err) {
    console.error("API Error in fetchOverview:", err);
    return {
      total_alerts_received: 0,
      investigation_groups_count: 0,
      alerts_requiring_review: 0,
      recent_investigations: [],
    };
  }
}

export async function fetchAlerts(params?: {
  source_type?: string;
  severity?: string;
  status?: string;
  search?: string;
  limit?: number;
  offset?: number;
}): Promise<AlertListResponse> {
  const searchParams = new URLSearchParams();
  if (params?.source_type) searchParams.set("source_type", params.source_type);
  if (params?.severity) searchParams.set("severity", params.severity);
  if (params?.status) searchParams.set("status", params.status);
  if (params?.search) searchParams.set("search", params.search);
  if (params?.limit) searchParams.set("limit", String(params.limit));
  if (params?.offset) searchParams.set("offset", String(params.offset));

  const url = `${API_BASE_URL}/api/alerts?${searchParams.toString()}`;
  try {
    const res = await fetchWithAuth(url, { cache: "no-store" });
    if (!res.ok) {
      throw new Error(`Failed to list alerts: ${res.statusText}`);
    }
    return await res.json();
  } catch (err) {
    console.error("API Error in fetchAlerts:", err);
    return { items: [], total: 0, limit: 50, offset: 0 };
  }
}

export async function fetchAlertById(id: string): Promise<Alert | null> {
  try {
    const res = await fetchWithAuth(`${API_BASE_URL}/api/alerts/${id}`, {
      cache: "no-store",
    });
    if (!res.ok) return null;
    return await res.json();
  } catch (err) {
    console.error("API Error in fetchAlertById:", err);
    return null;
  }
}

export async function ingestAlert(
  payload: Record<string, any>
): Promise<{ ok: boolean; data?: Alert; error?: string }> {
  try {
    const res = await fetchWithAuth(`${API_BASE_URL}/api/alerts/ingest`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });

    const data = await res.json();
    if (!res.ok) {
      return {
        ok: false,
        error: extractApiError(data, "Could not add alert."),
      };
    }
    return { ok: true, data };
  } catch (err: any) {
    return {
      ok: false,
      error: err.message || "Could not connect to the server.",
    };
  }
}

export async function fetchInvestigations(): Promise<InvestigationSummary[]> {
  try {
    const res = await fetchWithAuth(`${API_BASE_URL}/api/investigations`, {
      cache: "no-store",
    });
    if (!res.ok) return [];
    const data = await res.json();
    return Array.isArray(data) ? data : data.items || [];
  } catch (err) {
    console.error("API Error in fetchInvestigations:", err);
    return [];
  }
}
