import React, { lazy, Suspense, useEffect } from 'react';
import { BrowserRouter as Router, Navigate, Route, Routes, useLocation, useParams } from 'react-router-dom';
import { Provider } from 'react-redux';
import { store, useAppDispatch } from './store';
import { fetchProviders, hydrateSettings } from './store/slices/settingsSlice';
import { fetchReports } from './store/slices/reportsSlice';
import { loadPersistedSettings } from './store/middleware/persistMiddleware';
import { AppShell, useApplyTheme } from './ui/kit';

const About = lazy(() => import('./pages/About'));
const Analyze = lazy(() => import('./pages/Analyze'));
const Report = lazy(() => import('./pages/Report'));
const Reports = lazy(() => import('./pages/Reports'));
const RuleLab = lazy(() => import('./pages/RuleLab'));
const Coverage = lazy(() => import('./pages/Coverage'));
const Engine = lazy(() => import('./pages/Engine'));

/** Each route change starts at the top, like a page load. */
const ScrollReset: React.FC = () => {
  const { pathname } = useLocation();
  useEffect(() => {
    window.scrollTo(0, 0);
  }, [pathname]);
  return null;
};

const OldBrief: React.FC = () => <Navigate to={`/reports/${useParams().id}`} replace />;

const AppContent: React.FC = () => {
  const dispatch = useAppDispatch();
  useApplyTheme();

  // Hydrate settings from localStorage, then load the current model lists
  // so a stale saved model is replaced before any analysis runs.
  useEffect(() => {
    const persisted = loadPersistedSettings();
    if (persisted) {
      dispatch(hydrateSettings(persisted));
    }
    dispatch(fetchProviders());
    dispatch(fetchReports());
  }, [dispatch]);

  return (
    <Router>
      <ScrollReset />
      <Suspense fallback={<div className="page t2">Loading…</div>}>
        <Routes>
          <Route path="/about" element={<About />} />
          <Route element={<AppShell />}>
            <Route path="/reports" element={<Reports />} />
            <Route path="/reports/:id" element={<Report />} />
            <Route path="/analyze" element={<Analyze />} />
            <Route path="/lab" element={<RuleLab />} />
            <Route path="/coverage" element={<Coverage />} />
            <Route path="/engine" element={<Engine />} />
          </Route>
          {/* Old addresses */}
          <Route path="/" element={<Navigate to="/reports" replace />} />
          <Route path="/brief/:id" element={<OldBrief />} />
          <Route path="/library" element={<Navigate to="/reports" replace />} />
          <Route path="/rules" element={<Navigate to="/lab" replace />} />
          <Route path="/qa" element={<Navigate to="/lab" replace />} />
          <Route path="/settings" element={<Navigate to="/engine" replace />} />
          <Route path="*" element={<Navigate to="/reports" replace />} />
        </Routes>
      </Suspense>
    </Router>
  );
};

function App() {
  return (
    <Provider store={store}>
      <AppContent />
    </Provider>
  );
}

export default App;
