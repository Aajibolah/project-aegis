import { useCallback, useEffect, useRef, useState } from "react"
import { ApiError, request, type EventRecord, type Incident, type Process, type Status } from "./api"

const KEEP = 60

export interface Snapshot {
  status: Status
  processes: Process[]
  incidents: Incident[]
  events: EventRecord[]
}

/** Polls the daemon once a second, never overlapping requests. */
export function useDaemon(token: string, onUnauthorized: () => void) {
  const [data, setData] = useState<Snapshot | null>(null)
  const [error, setError] = useState<string | null>(null)
  const cursor = useRef({ seq: 0, events: [] as EventRecord[], uptime: 0 })
  const unauthorized = useRef(onUnauthorized)
  unauthorized.current = onUnauthorized
  const refreshNow = useRef<() => void>(() => {})

  useEffect(() => {
    let stopped = false
    let busy = false
    let timer = 0
    cursor.current = { seq: 0, events: [], uptime: 0 }

    const tick = async () => {
      if (busy) return
      busy = true
      window.clearTimeout(timer)
      try {
        const status = await request<Status>(token, "/status")
        // A restarted daemon numbers events from the beginning again.
        if (status.uptime_secs < cursor.current.uptime || status.events_total < cursor.current.seq) {
          cursor.current = { seq: 0, events: [], uptime: 0 }
        }
        cursor.current.uptime = status.uptime_secs
        const [processes, incidents, fresh] = await Promise.all([
          request<Process[]>(token, "/processes"),
          request<Incident[]>(token, "/incidents"),
          request<EventRecord[]>(token, `/events?after=${cursor.current.seq}`),
        ])
        if (stopped) return
        if (fresh.length) {
          cursor.current.seq = fresh[fresh.length - 1].seq
          cursor.current.events = [...fresh.reverse(), ...cursor.current.events].slice(0, KEEP)
        }
        setData({ status, processes, incidents, events: cursor.current.events })
        setError(null)
      } catch (e) {
        if (stopped) return
        if (e instanceof ApiError && e.status === 401) unauthorized.current()
        else setError(e instanceof ApiError ? e.message : "Cannot reach the daemon.")
      } finally {
        busy = false
        if (!stopped) timer = window.setTimeout(tick, 1000)
      }
    }

    refreshNow.current = tick
    tick()
    return () => {
      stopped = true
      window.clearTimeout(timer)
    }
  }, [token])

  const refresh = useCallback(() => refreshNow.current(), [])
  return { data, error, refresh }
}
