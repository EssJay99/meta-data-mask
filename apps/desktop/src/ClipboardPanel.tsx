import { useEffect, useRef, useState } from "react";

type ClipboardPanelProps = {
  enabled: boolean;
  onStatus: (protectedState: boolean) => void;
};

const SECRET_HINT =
  /(?:password|passwd|secret|token|api[_-]?key|bearer\s+[a-z0-9\-._~+/]+=*)/i;

export function ClipboardPanel({ enabled, onStatus }: ClipboardPanelProps) {
  const [seconds, setSeconds] = useState(30);
  const [lastAction, setLastAction] = useState("Idle");
  const onStatusRef = useRef(onStatus);
  onStatusRef.current = onStatus;

  useEffect(() => {
    onStatusRef.current(enabled);
    if (!enabled) {
      setLastAction("Clipboard hygiene is off.");
      return;
    }

    let clearTimer: number | undefined;

    async function tick() {
      try {
        if (!navigator.clipboard?.readText) {
          setLastAction("Clipboard API unavailable in this context.");
          return;
        }
        const text = await navigator.clipboard.readText();
        if (!text) {
          setLastAction("Clipboard empty.");
          return;
        }
        if (SECRET_HINT.test(text) || text.length > 80) {
          window.clearTimeout(clearTimer);
          clearTimer = window.setTimeout(async () => {
            await navigator.clipboard.writeText("");
            setLastAction(`Cleared sensitive clipboard after ${seconds}s.`);
          }, seconds * 1000);
          setLastAction("Sensitive clipboard content scheduled for clearing.");
        } else {
          setLastAction("Clipboard watched. No secret-like content detected.");
        }
      } catch {
        setLastAction(
          "Clipboard watch needs permission. Grant access when prompted.",
        );
      }
    }

    void tick();
    const interval = window.setInterval(() => void tick(), 4000);
    return () => {
      window.clearInterval(interval);
      window.clearTimeout(clearTimer);
    };
  }, [enabled, seconds]);

  return (
    <section className="tool-panel" aria-labelledby="clipboard-heading">
      <div className="section-heading">
        <div>
          <p className="eyebrow">Paste safety</p>
          <h2 id="clipboard-heading">Clipboard Hygiene</h2>
        </div>
        <label className="inline-control">
          Clear after
          <input
            type="number"
            min={5}
            max={300}
            value={seconds}
            disabled={!enabled}
            onChange={(event) =>
              setSeconds(Math.max(5, Number(event.target.value) || 30))
            }
          />
          sec
        </label>
      </div>
      <p className="panel-empty">{lastAction}</p>
    </section>
  );
}
