import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { API_URL } from "../api.ts";
import type { EventRecord } from "../types.ts";

interface PortalDataContextValue {
  events: EventRecord[];
  loading: boolean;
  refreshing: boolean;
  error: string | null;
  refreshEvents: () => Promise<void>;
}

const PortalDataContext = createContext<PortalDataContextValue | null>(null);

export function PortalDataProvider({ children }: { children: ReactNode }) {
  const [events, setEvents] = useState<EventRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadedEvents = useRef(false);
  const requestInFlight = useRef<Promise<void> | null>(null);

  const refreshEvents = useCallback(async () => {
    if (requestInFlight.current) {
      return requestInFlight.current;
    }

    const promise = (async () => {
      if (loadedEvents.current) {
        setRefreshing(true);
      } else {
        setLoading(true);
      }
      setError(null);
      try {
        const response = await fetch(`${API_URL}/api/events?limit=100`, {
          cache: "no-store",
        });
        if (!response.ok) {
          throw new Error(`Backend returned HTTP ${response.status}.`);
        }
        const raw = (await response.json()) as unknown;
        if (!Array.isArray(raw)) {
          throw new Error("Events endpoint returned an unexpected response.");
        }
        const sorted = [...(raw as EventRecord[])].sort((a, b) => b.id - a.id);
        setEvents(sorted);
        loadedEvents.current = true;
      } catch (err) {
        setError(
          err instanceof Error
            ? `Could not load audit logs from ${API_URL}: ${err.message}`
            : `Could not reach the AgentShield backend at ${API_URL}.`,
        );
      } finally {
        setLoading(false);
        setRefreshing(false);
        requestInFlight.current = null;
      }
    })();

    requestInFlight.current = promise;
    return promise;
  }, []);

  useEffect(() => {
    void refreshEvents();
  }, [refreshEvents]);

  const value = useMemo<PortalDataContextValue>(
    () => ({ events, loading, refreshing, error, refreshEvents }),
    [events, loading, refreshing, error, refreshEvents],
  );

  return (
    <PortalDataContext.Provider value={value}>
      {children}
    </PortalDataContext.Provider>
  );
}

export function usePortalData(): PortalDataContextValue {
  const ctx = useContext(PortalDataContext);
  if (!ctx) {
    throw new Error("usePortalData must be used within a PortalDataProvider");
  }
  return ctx;
}
