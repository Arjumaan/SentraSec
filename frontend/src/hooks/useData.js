import { useState, useEffect, useCallback, useRef } from 'react';
import { wsService } from '../services/api';

/**
 * Hook for fetching data with loading and error states
 */
export function useFetch(fetchFn, deps = []) {
    const [data, setData] = useState(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState(null);

    const fetch = useCallback(async () => {
        setLoading(true);
        setError(null);
        try {
            const result = await fetchFn();
            setData(result);
        } catch (err) {
            setError(err.message);
        } finally {
            setLoading(false);
        }
    }, deps);

    useEffect(() => {
        fetch();
    }, [fetch]);

    return { data, loading, error, refetch: fetch };
}

/**
 * Hook for WebSocket real-time updates
 */
export function useWebSocket(channel = 'dashboard') {
    const [connected, setConnected] = useState(false);
    const [lastMessage, setLastMessage] = useState(null);
    const listenersRef = useRef(new Map());

    useEffect(() => {
        wsService.connect(channel);

        const handleConnected = () => setConnected(true);
        const handleDisconnected = () => setConnected(false);
        const handleMessage = (data) => setLastMessage(data);

        wsService.on('connected', handleConnected);
        wsService.on('disconnected', handleDisconnected);
        wsService.on('new_alert', handleMessage);
        wsService.on('new_threat', handleMessage);
        wsService.on('alert_update', handleMessage);

        return () => {
            wsService.off('connected', handleConnected);
            wsService.off('disconnected', handleDisconnected);
            wsService.off('new_alert', handleMessage);
            wsService.off('new_threat', handleMessage);
            wsService.off('alert_update', handleMessage);
            wsService.disconnect();
        };
    }, [channel]);

    const subscribe = useCallback((ch) => wsService.subscribe(ch), []);
    const unsubscribe = useCallback((ch) => wsService.unsubscribe(ch), []);

    return { connected, lastMessage, subscribe, unsubscribe };
}

/**
 * Hook for polling data at intervals
 */
export function usePolling(fetchFn, interval = 30000, deps = []) {
    const [data, setData] = useState(null);
    const [loading, setLoading] = useState(true);

    useEffect(() => {
        let mounted = true;

        const poll = async () => {
            if (!mounted) return;
            try {
                const result = await fetchFn();
                if (mounted) {
                    setData(result);
                    setLoading(false);
                }
            } catch (err) {
                console.error('Polling error:', err);
            }
        };

        poll();
        const intervalId = setInterval(poll, interval);

        return () => {
            mounted = false;
            clearInterval(intervalId);
        };
    }, [...deps, interval]);

    return { data, loading };
}

/**
 * Hook for managing local storage
 */
export function useLocalStorage(key, initialValue) {
    const [storedValue, setStoredValue] = useState(() => {
        try {
            const item = window.localStorage.getItem(key);
            return item ? JSON.parse(item) : initialValue;
        } catch (error) {
            return initialValue;
        }
    });

    const setValue = (value) => {
        try {
            const valueToStore = value instanceof Function ? value(storedValue) : value;
            setStoredValue(valueToStore);
            window.localStorage.setItem(key, JSON.stringify(valueToStore));
        } catch (error) {
            console.error('Error saving to localStorage:', error);
        }
    };

    return [storedValue, setValue];
}

/**
 * Hook for managing filters and search
 */
export function useFilters(initialFilters = {}) {
    const [filters, setFilters] = useState(initialFilters);

    const updateFilter = useCallback((key, value) => {
        setFilters(prev => ({ ...prev, [key]: value }));
    }, []);

    const clearFilters = useCallback(() => {
        setFilters(initialFilters);
    }, [initialFilters]);

    const clearFilter = useCallback((key) => {
        setFilters(prev => {
            const newFilters = { ...prev };
            delete newFilters[key];
            return newFilters;
        });
    }, []);

    return { filters, updateFilter, clearFilters, clearFilter };
}

/**
 * Hook for debouncing values
 */
export function useDebounce(value, delay = 300) {
    const [debouncedValue, setDebouncedValue] = useState(value);

    useEffect(() => {
        const handler = setTimeout(() => {
            setDebouncedValue(value);
        }, delay);

        return () => clearTimeout(handler);
    }, [value, delay]);

    return debouncedValue;
}

/**
 * Hook for tracking time since an event
 */
export function useTimeSince(timestamp) {
    const [timeSince, setTimeSince] = useState('');

    useEffect(() => {
        const update = () => {
            if (!timestamp) {
                setTimeSince('');
                return;
            }

            const diff = (Date.now() - new Date(timestamp).getTime()) / 1000;

            if (diff < 60) {
                setTimeSince('Just now');
            } else if (diff < 3600) {
                setTimeSince(`${Math.floor(diff / 60)}m ago`);
            } else if (diff < 86400) {
                setTimeSince(`${Math.floor(diff / 3600)}h ago`);
            } else {
                setTimeSince(`${Math.floor(diff / 86400)}d ago`);
            }
        };

        update();
        const interval = setInterval(update, 60000);

        return () => clearInterval(interval);
    }, [timestamp]);

    return timeSince;
}
