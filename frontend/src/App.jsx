import { BrowserRouter, Link, Navigate, Route, Routes } from 'react-router-dom';
import { ShieldAlert } from 'lucide-react';
import { AuthProvider, roleHomePath, useAuth } from './context/AuthContext';
import LoginPage from './pages/LoginPage';
import UserPortalPage from './pages/UserPortalPage';
import AnalystDashboardPage from './pages/AnalystDashboardPage';
import AdminDashboardPage from './pages/AdminDashboardPage';

function ProtectedRoute({ allowedRoles, children }) {
  const { user, loading } = useAuth();

  if (loading) {
    return (
      <div className="flex min-h-dvh items-center justify-center bg-slate-950 text-sm text-slate-300">
        Verifying AegisAI session…
      </div>
    );
  }

  if (!user) {
    return <Navigate to="/login" replace />;
  }

  if (allowedRoles && !allowedRoles.includes(user.role)) {
    return (
      <div className="flex min-h-dvh items-center justify-center bg-slate-950 px-4">
        <div className="max-w-md rounded-2xl border border-rose-500/40 bg-slate-900 p-6 text-center">
          <ShieldAlert className="mx-auto mb-3 h-10 w-10 text-rose-400" aria-hidden="true" />
          <h1 className="text-xl font-bold text-white">403 · Role Access Denied</h1>
          <p className="mt-2 text-sm text-slate-300">
            Your signed-in role (<strong>{user.role}</strong>) cannot access this route. Each AegisAI role is strictly isolated to its own pages.
          </p>
          <Link
            to={roleHomePath(user.role)}
            className="mt-5 inline-flex rounded-xl bg-emerald-500 px-4 py-2 text-sm font-bold text-slate-950 hover:bg-emerald-400"
          >
            Return to My Authorized Workspace
          </Link>
        </div>
      </div>
    );
  }

  return children;
}

function RootRedirect() {
  const { user, loading } = useAuth();
  if (loading) {
    return null;
  }
  return <Navigate to={user ? roleHomePath(user.role) : '/login'} replace />;
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route
            path="/user"
            element={
              <ProtectedRoute allowedRoles={['user']}>
                <UserPortalPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/analyst"
            element={
              <ProtectedRoute allowedRoles={['analyst']}>
                <AnalystDashboardPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/admin"
            element={
              <ProtectedRoute allowedRoles={['admin']}>
                <AdminDashboardPage />
              </ProtectedRoute>
            }
          />
          <Route path="/" element={<RootRedirect />} />
          <Route path="*" element={<RootRedirect />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
