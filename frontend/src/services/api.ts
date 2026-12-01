import axios from 'axios';
import type {
  AnomalyDetectResponse,
  AuthResponse,
  DashboardStats,
  ModelMetric,
  NetworkAnalysisResponse,
  NetworkUploadResponse,
  PhishingScanResponse,
  PredictionHistoryItem,
  SecurityAlert,
  User,
} from '@/types';

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || '';

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  timeout: 60000,
});

apiClient.interceptors.request.use((config) => {
  const token = localStorage.getItem('cybershield_token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401 && !window.location.pathname.includes('/login')) {
      localStorage.removeItem('cybershield_token');
    }
    return Promise.reject(error);
  }
);

export const authApi = {
  login: async (username_or_email: string, password: string): Promise<AuthResponse> => {
    const { data } = await apiClient.post<AuthResponse>('/api/auth/login', {
      username_or_email,
      password,
    });
    return data;
  },
  register: async (payload: {
    username: string;
    email: string;
    full_name: string;
    password: string;
  }): Promise<AuthResponse> => {
    const { data } = await apiClient.post<AuthResponse>('/api/auth/register', payload);
    return data;
  },
  me: async (): Promise<User> => {
    const { data } = await apiClient.get<User>('/api/auth/me');
    return data;
  },
};

export const dashboardApi = {
  getStats: async (): Promise<DashboardStats> => {
    const { data } = await apiClient.get<DashboardStats>('/api/dashboard/stats');
    return data;
  },
  replayEvent: async (count = 3) => {
    const { data } = await apiClient.post(`/api/dashboard/replay-event?count=${count}`);
    return data;
  },
  getHealth: async () => {
    const { data } = await apiClient.get('/api/health');
    return data;
  },
};

export const networkApi = {
  uploadCsv: async (file: File): Promise<NetworkUploadResponse> => {
    const formData = new FormData();
    formData.append('file', file);
    const { data } = await apiClient.post<NetworkUploadResponse>('/api/network/upload', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
    });
    return data;
  },
  analyze: async (payload: {
    upload_id?: string;
    model_choice: 'xgboost' | 'random_forest';
    dataset_profile: 'CICIDS2017' | 'UNSW-NB15';
    records?: Array<Record<string, unknown>>;
    create_alerts?: boolean;
  }): Promise<NetworkAnalysisResponse> => {
    const { data } = await apiClient.post<NetworkAnalysisResponse>('/api/network/analyze', payload);
    return data;
  },
  downloadSample: async (profile: 'cicids2017' | 'unsw_nb15' | 'anomaly'): Promise<Blob> => {
    const { data } = await apiClient.get(`/api/network/samples/${profile}`, {
      responseType: 'blob',
    });
    return data;
  },
};

export const phishingApi = {
  scanUrl: async (
    url: string,
    model_choice: 'xgboost' | 'random_forest' | 'logistic_regression'
  ): Promise<PhishingScanResponse> => {
    const { data } = await apiClient.post<PhishingScanResponse>('/api/phishing/scan', {
      url,
      model_choice,
    });
    return data;
  },
};

export const anomalyApi = {
  uploadAndDetect: async (file: File): Promise<AnomalyDetectResponse> => {
    const formData = new FormData();
    formData.append('file', file);
    const { data } = await apiClient.post<AnomalyDetectResponse>('/api/anomaly/upload-detect', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
    });
    return data;
  },
  detectRecords: async (records: Array<Record<string, unknown>>): Promise<AnomalyDetectResponse> => {
    const { data } = await apiClient.post<AnomalyDetectResponse>('/api/anomaly/detect', { records });
    return data;
  },
};

export const threatsApi = {
  getIntel: async (params?: { category?: string; severity?: string; lookup_ip?: string }) => {
    const { data } = await apiClient.get('/api/threats', { params });
    return data;
  },
};

export const alertsApi = {
  list: async (params?: { severity?: string; status?: string; category?: string; search?: string }): Promise<SecurityAlert[]> => {
    const { data } = await apiClient.get<SecurityAlert[]>('/api/alerts', { params });
    return data;
  },
  update: async (id: number, payload: { status?: string; analyst_notes?: string }): Promise<SecurityAlert> => {
    const { data } = await apiClient.patch<SecurityAlert>(`/api/alerts/${id}`, payload);
    return data;
  },
};

export const analyticsApi = {
  getAnalytics: async (params?: {
    start_date?: string;
    end_date?: string;
    attack_category?: string;
    severity?: string;
    prediction_type?: string;
  }) => {
    const { data } = await apiClient.get('/api/analytics', { params });
    return data;
  },
  getHistory: async (params?: {
    prediction_type?: string;
    severity?: string;
    search?: string;
  }): Promise<PredictionHistoryItem[]> => {
    const { data } = await apiClient.get<PredictionHistoryItem[]>('/api/history', { params });
    return data;
  },
  getModelMetrics: async (): Promise<{ source: string; models: ModelMetric[] }> => {
    const { data } = await apiClient.get('/api/models/metrics');
    return data;
  },
  getAuditLogs: async () => {
    const { data } = await apiClient.get('/api/audit-logs');
    return data;
  },
};
