import { Navigate, Route, Routes } from 'react-router-dom'
import Layout from './components/Layout'
import Dashboard from './pages/Dashboard'
import Detection from './pages/Detection'
import Live from './pages/Live'
import Report from './pages/Report'
import Simulate from './pages/Simulate'
import UserRisk from './pages/UserRisk'

export default function App() {
  return (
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
  )
}
