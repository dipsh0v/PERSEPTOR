# perseptor-ui

The PERSEPTOR web app: React 19, Redux Toolkit, React Router, built with Vite.

```bash
npm install
npm start            # dev server on :3000, /api proxied to http://localhost:5000
npm test             # Vitest
npm run typecheck
npm run build        # production build in build/
```

Point the dev proxy at another backend with `BACKEND_URL=http://host:5000 npm start`.

| | |
|---|---|
| `src/pages/` | One file per screen: Landing, Analyze, Brief, Library, RuleLab, Coverage, Engine |
| `src/ui/` | The design system (`signal.css`) and shared components |
| `src/lib/` | Pure logic: building a brief from a report, pipeline stages, YAML helpers |
| `src/store/` | Redux slices for analysis, reports, rules and settings |
| `src/services/api.ts` | HTTP client with the session header |
