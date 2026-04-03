import axios from "axios";

export interface IPResult {
  ip: string;
  cloud: string;
  cidr: string;
  ip_version: string;
  ip_type: string;
  risk_score: number;
  status: string;
  threat_flags?: {
    spamhaus: boolean;
    tor_exit: boolean;
  };
}

const api = axios.create({
  baseURL: "http://127.0.0.1:5000/api",
  headers: {
    "Content-Type": "application/json",
  },
});

export const checkIPs = async (ips: string[]): Promise<IPResult[]> => {
  const response = await api.post("/check", { ips });
  return response.data;
};
