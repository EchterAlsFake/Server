// Privacy copy and click timings share one source so the cursor, checkbox and
// explanation always advance together. Times are local to the privacy scene.
export const privacySteps = [
  {
    at: 0.4,
    until: 4.5,
    label: "Screen privacy",
    copy: "Conceal sensitive details on your screen when other people are nearby",
  },
  {
    at: 4.5,
    until: 7,
    label: "Tor Integration",
    copy: "Route supported connections through Tor",
  },
  {
    at: 7,
    until: 11.5,
    label: "Protected connection",
    copy: "Pause downloads if the required route drops.*",
    footnote:
      "* Select a network interface, a proxy or Tor for all app traffic.",
  },
] as const;
