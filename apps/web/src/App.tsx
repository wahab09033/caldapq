import React, { useEffect, useState } from "react";
import { LandingPage } from "./components/LandingPage";
import { LegalPage } from "./components/LegalPage";
import { SecurityDesk, DeskTab } from "./components/SecurityDesk";

type AppRoute = "landing" | "app" | "privacy" | "terms";

const VALID_DESK_TABS = new Set<DeskTab>([
  "overview",
  "scanner",
  "vaults",
  "protocols",
  "recovery",
  "registry",
]);

function normalizeDeskTab(raw: string | null | undefined, fallback: DeskTab = "overview"): DeskTab {
  if (raw && VALID_DESK_TABS.has(raw as DeskTab)) {
    return raw as DeskTab;
  }
  return fallback;
}

function parseInitialRoute(): {
  view: AppRoute;
  tab: DeskTab;
  scanAddress?: string;
} {
  const path = window.location.pathname;
  const params = new URLSearchParams(window.location.search);
  const scanRaw = params.get("scan")?.trim() || undefined;
  const scan = scanRaw && /^0x[0-9a-fA-F]{40}$/.test(scanRaw) ? scanRaw : undefined;
  const tabParam = normalizeDeskTab(params.get("tab"), scan ? "scanner" : "overview");

  if (path.startsWith("/privacy")) {
    return { view: "privacy", tab: "overview" };
  }
  if (path.startsWith("/terms")) {
    return { view: "terms", tab: "overview" };
  }
  if (path.startsWith("/app")) {
    return { view: "app", tab: tabParam, scanAddress: scan };
  }
  return { view: "landing", tab: "overview", scanAddress: scan };
}

export const App: React.FC = () => {
  const initial = parseInitialRoute();
  const [route, setRoute] = useState<AppRoute>(initial.view);
  const [activeTab, setActiveTab] = useState<DeskTab>(initial.tab);
  const [pendingScanAddress, setPendingScanAddress] = useState<string | undefined>(
    initial.scanAddress
  );

  useEffect(() => {
    const onPop = () => {
      const next = parseInitialRoute();
      setRoute(next.view);
      setActiveTab(next.tab);
      setPendingScanAddress(next.scanAddress);
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  const handleLaunchApp = (tab: string = "overview", scanAddress?: string) => {
    const nextTab = (tab as DeskTab) || "overview";
    setActiveTab(nextTab);
    setPendingScanAddress(scanAddress);
    setRoute("app");
    const q = new URLSearchParams();
    if (nextTab !== "overview") q.set("tab", nextTab);
    if (scanAddress) q.set("scan", scanAddress);
    const qs = q.toString();
    window.history.pushState({}, "", `/app${qs ? `?${qs}` : ""}`);
    window.scrollTo({ top: 0 });
  };

  const handleReturnLanding = () => {
    setRoute("landing");
    window.history.pushState({}, "", "/");
    window.scrollTo({ top: 0 });
  };

  const handleOpenLegal = (kind: "privacy" | "terms") => {
    setRoute(kind);
    window.history.pushState({}, "", `/${kind}`);
    window.scrollTo({ top: 0 });
  };

  return (
    <>
      <div className="ambient-stage" aria-hidden="true">
        <div className="ambient-plane ambient-plane--copper" />
        <div className="ambient-plane ambient-plane--emerald" />
        <div className="ambient-plane ambient-plane--warm" />
      </div>

      {route === "landing" ? (
        <LandingPage onLaunchApp={handleLaunchApp} onOpenLegal={handleOpenLegal} />
      ) : route === "privacy" || route === "terms" ? (
        <LegalPage
          kind={route}
          onNavigateHome={handleReturnLanding}
          onNavigateApp={() => handleLaunchApp("overview")}
          onSwitchKind={handleOpenLegal}
        />
      ) : (
        <SecurityDesk
          activeTab={activeTab}
          onSelectTab={setActiveTab}
          initialScanAddress={pendingScanAddress}
          onBackToLanding={handleReturnLanding}
          onOpenLegal={handleOpenLegal}
        />
      )}
    </>
  );
};

export default App;
