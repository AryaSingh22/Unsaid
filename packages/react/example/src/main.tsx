import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { UnsaidProvider } from "@unsaid/react";

import { App } from "./App";

/** Must match the server's `realm` (passport-unsaid example: `EXAMPLE_REALM`, default `localhost`). */
const REALM = "localhost";

const root = document.getElementById("root");
if (root !== null) {
  createRoot(root).render(
    <StrictMode>
      <UnsaidProvider options={{ realm: REALM, baseUrl: "/unsaid" }}>
        <App />
      </UnsaidProvider>
    </StrictMode>,
  );
}
