import React from "react";
import ReactDOM from "react-dom/client";
import "./storage-shim.js";   // must come before Aura
import "./index.css";
import Aura from "./Aura.jsx";

ReactDOM.createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    <Aura />
  </React.StrictMode>
);
