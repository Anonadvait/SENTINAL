export type SourceType =
  | "SIEM_ALERT"
  | "EDR_ALERT"
  | "FIREWALL_ALERT"
  | "MANUAL_UPLOAD"
  | "EMAIL_REQUEST";

export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | "UNKNOWN";

export type AlertStatus =
  | "PENDING_REVIEW"
  | "IN_REVIEW"
  | "ESCALATED"
  | "CONTAINED"
  | "CLOSED";

export interface Alert {
  id: string;
  org_id: string;
  source_type: SourceType;
  source_identifier: string;
  event_type: string;
  source_severity: string;
  timestamp: string;
  ingested_at: string;
  source_ip: string | null;
  destination_ip: string | null;
  hostname: string | null;
  username: string | null;
  device_info: Record<string, any>;
  user_info: Record<string, any>;
  raw_alert: Record<string, any>;
  normalized_data: Record<string, any>;
  dedup_fingerprint: string;
  status: AlertStatus;
  created_at: string;
  updated_at: string;
}

export interface AlertListResponse {
  items: Alert[];
  total: number;
  limit: number;
  offset: number;
}

export interface InvestigationSummary {
  id: string;
  title: string;
  status: string;
  severity: string;
  member_count: number;
  created_at: string;
  updated_at: string;
}

export interface OverviewMetrics {
  total_alerts_received: number;
  investigation_groups_count: number;
  alerts_requiring_review: number;
  recent_investigations: InvestigationSummary[];
}

export interface HealthStatus {
  status: string;
  version: string;
  database: string;
  redis: string;
  timestamp: string;
}

export interface UserProfile {
  id: string;
  org_id: string;
  email: string;
  username?: string | null;
  full_name: string;
  date_of_birth?: string | null;
  role: string;
  is_active: boolean;
  email_verified: boolean;
  email_verified_at?: string | null;
}

export interface RegisterPayload {
  full_name: string;
  username: string;
  password: string;
  date_of_birth: string;
  email: string;
}

export interface RegisterResult {
  user_id: string;
  email: string;
  username: string;
  full_name: string;
  email_verified: boolean;
  verification_delivery: "smtp" | "local_preview";
  expires_in_seconds: number;
  message: string;
  dev_verification_code?: string | null;
}

