import React, { lazy, Suspense, useEffect } from 'react';
import { BrowserRouter as Router, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { Provider } from 'react-redux';
import { store, useAppDispatch } from './store';
import { fetchProviders, hydrateSettings } from './store/slices/settingsSlice';
import { fetchReports } from './store/slices/reportsSlice';
import { loadPersistedSettings } from './store/middleware/persistMiddleware';
import { AppShell } from './ui/components';

const Landing = lazy(() => import('./pages/Landing'));
const Analyze = lazy(() => import('./pages/Analyze'));
const Brief = lazy(() => import('./pages/Brief'));
const Library = lazy(() => import('./pages/Library'));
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

const AppContent: React.FC = () => {
  const dispatch = useAppDispatch();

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
      <Suspense fallback={<div className="lbl" style={{ padding: 32 }}>Loading…</div>}>
        <Routes>
          <Route path="/" element={<Landing />} />
          <Route path="/brief/:id" element={<Brief />} />
          <Route element={<AppShell />}>
            <Route path="/analyze" element={<Analyze />} />
            <Route path="/library" element={<Library />} />
            <Route path="/lab" element={<RuleLab />} />
            <Route path="/coverage" element={<Coverage />} />
            <Route path="/engine" element={<Engine />} />
          </Route>
          {/* Old addresses */}
          <Route path="/reports" element={<Navigate to="/library" replace />} />
          <Route path="/rules" element={<Navigate to="/lab" replace />} />
          <Route path="/qa" element={<Navigate to="/lab" replace />} />
          <Route path="/settings" element={<Navigate to="/engine" replace />} />
          <Route path="/about" element={<Navigate to="/" replace />} />
          <Route path="*" element={<Navigate to="/" replace />} />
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
