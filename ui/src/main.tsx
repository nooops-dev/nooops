import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "@fontsource/alata/400.css";
import "@fontsource/instrument-sans/400.css";
import "@fontsource/instrument-sans/500.css";
import "@fontsource/instrument-sans/600.css";
import "@fontsource/spline-sans-mono/400.css";
import "@fontsource/spline-sans-mono/500.css";
import "@fontsource/spline-sans-mono/600.css";
import "./index.css";
import App from "./App.js";
import PhoneApp, { phoneRouteId } from "./PhoneApp.js";
import SiteAdminApp from "./components/SiteAdminApp.js";
import { autoHideScrollbars } from "./scrollbars.js";

autoHideScrollbars();

// The phone approval screen is separate from the dashboard: it uses the phone's own credential.
const phoneId = phoneRouteId(window.location.pathname);

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    {window.location.pathname === "/admin" ? <SiteAdminApp /> : phoneId === undefined ? <App /> : <PhoneApp focusId={phoneId} />}
  </StrictMode>,
);
