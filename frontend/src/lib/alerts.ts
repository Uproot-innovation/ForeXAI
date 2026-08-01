import { createContext, useContext } from 'react'
import type { AlertFeed } from './types'

export interface AlertsContextValue {
  feed: AlertFeed | null
  /** Re-fetch the alert feed — call after applying or acknowledging anything. */
  refresh: () => void | Promise<void>
}

export const AlertsContext = createContext<AlertsContextValue>({
  feed: null,
  refresh: () => {},
})

export const useAlerts = () => useContext(AlertsContext)
