const DEFAULT_LOCAL_API_URL = "http://127.0.0.1:8000";
// Replace with your deployed Render backend URL or set VITE_API_URL at build time.
const DEFAULT_PROD_API_URL = "https://agentshield-api.onrender.com";

function normalizeBaseUrl(url: string): string {
  return url.trim().replace(/\/+$/, "");
}

const configuredUrl = import.meta.env.VITE_API_URL;

export const API_URL = configuredUrl
  ? normalizeBaseUrl(configuredUrl)
  : import.meta.env.PROD
    ? DEFAULT_PROD_API_URL
    : DEFAULT_LOCAL_API_URL;
