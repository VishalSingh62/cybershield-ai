export type Severity = 'Critical' | 'High' | 'Medium' | 'Low';
export type AlertStatus = 'New' | 'Investigating' | 'Resolved';

export interface User {
  id: number;
  username: string;
  email: string;
  full_name: string;
  role: 'Admin' | 'Security Analyst' | string;
  is_active: boolean;
  created_at: string;
}

export interface AuthResponse {
  access_token: string;
  token_type: string;
  expires_in_minutes: number;
  user: User;
}

export interface DashboardStats {
  kpis: {
    total_network_events: number;
    threats_detected: number;
    critical_threats: number;
    suspicious_ip_events: number;
    phishing_urls_detected: number;
    anomalies_detected: number;
    overall_risk_score: number;
    detection_rate_pct: number;
  };
  threat_activity_timeline: Array<{
    time: string;
    threats: number;
    benign: number;
    packets: number;
    traffic_kb: number;
  }>;
  attack_category_distribution: Array<{ category: string; count: number }>;
  threat_severity_breakdown: Array<{ severity: Severity; count: number }>;
  recent_incidents: Array<{
    id: number;
    title: string;
    category: string;
    severity: Severity;
    status: AlertStatus;
    source_ip?: string;
    data_source_type: string;
    created_at: string;
  }>;
  model_confidence_summary: Array<{
    model: string;
    avg_confidence: number;
    predictions: number;
  }>;
  live_feed: Array<{
    id: number;
    src_ip: string;
    dst_ip: string;
    dst_port: number;
    protocol: string;
    attack_category: string;
    predicted_label: string;
    confidence_score: number;
    risk_severity: Severity;
    model_used: string;
    data_source_type: string;
    timestamp: string;
  }>;
  data_source_breakdown: Record<string, number>;
  integration_status: {
    mode: string;
    live_siem_connected: boolean;
    best_nid_model: string;
    best_nid_f1: number | null;
  };
}

export interface NetworkUploadResponse {
  upload_id: string;
  filename: string;
  row_count: number;
  columns: string[];
  missing_required_columns: string[];
  validation_status: string;
  dataset_profile_guess: 'CICIDS2017' | 'UNSW-NB15';
  preview_rows: Array<Record<string, unknown>>;
}

export interface NetworkPredictionRow {
  row_index: number;
  src_ip: string;
  dst_ip: string;
  dst_port: number;
  protocol: string;
  predicted_label: string;
  attack_category: string;
  confidence_score: number | null;
  risk_severity: Severity;
  top_contributing_features: Array<{
    feature: string;
    shap_impact: number;
    direction: string;
  }>;
  recommended_actions: string[];
}

export interface NetworkAnalysisResponse {
  batch_id: string;
  model_used: string;
  dataset_profile: string;
  supported_categories: string[];
  total_records: number;
  threats_detected: number;
  benign_count: number;
  category_breakdown: Record<string, number>;
  severity_breakdown: Record<string, number>;
  alerts_created: number;
  results: NetworkPredictionRow[];
}

export interface PhishingScanResponse {
  scan_id: number;
  url: string;
  domain: string;
  predicted_label: 'Legitimate' | 'Suspicious';
  confidence_score: number;
  risk_level: Severity;
  risk_score: number;
  model_used: string;
  extracted_features: Record<string, number>;
  feature_contributions: Array<{
    feature: string;
    shap_impact: number;
    direction: string;
    value?: number;
  }>;
  recommendations: string[];
  uncertainty_notice: string;
  created_at: string;
}

export interface AnomalyDetectResponse {
  batch_id: string;
  model_used: string;
  total_records: number;
  anomalous_count: number;
  normal_count: number;
  anomaly_rate: number;
  results: Array<{
    row_index: number;
    source_ip: string;
    destination_port: number;
    packet_rate: number;
    byte_volume: number;
    anomaly_score: number;
    raw_decision_score: number;
    is_anomaly: boolean;
    activity_status: 'Anomalous' | 'Normal';
    risk_level: Severity;
    top_deviations: Array<{
      feature: string;
      observed: number;
      baseline_mean: number;
      z_score: number;
    }>;
    timestamp: string;
  }>;
}

export interface SecurityAlert {
  id: number;
  title: string;
  category: string;
  severity: Severity;
  status: AlertStatus;
  description: string;
  source_ip: string | null;
  target_asset: string | null;
  recommended_action: string | null;
  analyst_notes: string | null;
  data_source_type: string;
  resolved_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface ModelMetric {
  model_key: string;
  model_name: string;
  task_type: string;
  dataset_name: string;
  dataset_rows: number;
  accuracy: number | null;
  precision_score: number | null;
  recall_score: number | null;
  f1_score: number | null;
  roc_auc: number | null;
  false_positive_rate: number | null;
  training_time_sec: number;
  confusion_matrix: {
    labels: string[];
    matrix: number[][];
  } | null;
  class_report: Record<string, Record<string, number>> | null;
  shap_importance: Array<{
    feature: string;
    importance: number;
    normalized_pct: number;
  }> | null;
  trained_at: string | null;
}

export interface PredictionHistoryItem {
  id: number;
  prediction_type: string;
  model_name: string;
  target_identifier: string;
  predicted_label: string;
  attack_category: string;
  confidence_score: number | null;
  risk_severity: Severity;
  data_source_type: string;
  details_json: Record<string, unknown> | null;
  created_at: string;
}
