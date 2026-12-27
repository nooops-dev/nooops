import { createRoot } from "react-dom/client";
import { InteractiveBackground } from "./components/InteractiveBackground.js";

// Background for the 404 page, which the Worker serves without the rest of the app.
createRoot(document.getElementById("oops-bg")!).render(<InteractiveBackground avoidPanels />);
