import { useCallback, useEffect, useState } from 'react'
import { api } from './api'

export interface Loaded<T> {
  data: T | null
  error: Error | null
  loading: boolean
  reload: () => void
}

// useApi loads a path again whenever it changes. A null path loads nothing.
export function useApi<T>(path: string | null): Loaded<T> {
  const [state, setState] = useState<{ path: string | null; data: T | null; error: Error | null }>({ path: null, data: null, error: null })
  const [round, setRound] = useState(0)
  useEffect(() => {
    if (!path) return
    const stop = new AbortController()
    api<T>(path, { signal: stop.signal }).then(
      (data) => setState({ path, data, error: null }),
      (error: Error) => {
        if (!stop.signal.aborted) setState({ path, data: null, error })
      },
    )
    return () => stop.abort()
  }, [path, round])
  const reload = useCallback(() => setRound((n) => n + 1), [])
  const current = state.path === path
  return { data: current ? state.data : null, error: current ? state.error : null, loading: path !== null && !current, reload }
}
