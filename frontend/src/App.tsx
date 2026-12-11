import { lazy, Suspense } from 'react'
import { Navigate, Route, Routes } from 'react-router-dom'
import Layout from './components/Layout'
import { Loading } from './components/ui'

const Dashboard = lazy(() => import('./pages/Dashboard'))
const Detection = lazy(() => import('./pages/Detection'))
const Live = lazy(() => import('./pages/Live'))
const Report = lazy(() => import('./pages/Report'))
const Simulate = lazy(() => import('./pages/Simulate'))
const UserRisk = lazy(() => import('./pages/UserRisk'))

export default function App() {
  return (
    <Suspense fallback={<Loading label="Loading…" tall />}>
      <Routes>
        <Route element={<Layout />}>
          <Route index element={<Dashboard />} />
          <Route path="detection" element={<Detection />} />
          <Route path="user-risk" element={<UserRisk />} />
          <Route path="user-risk/:userId" element={<UserRisk />} />
          <Route path="live" element={<Live />} />
          <Route path="simulate" element={<Simulate />} />
          <Route path="report" element={<Report />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </Suspense>
  )
}
