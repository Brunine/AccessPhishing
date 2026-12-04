import { Navigate, Route, Routes } from "react-router-dom";
import { useSession } from "./auth";
import { KeyGate, Layout } from "./components/Layout";
import { Spinner } from "./components/ui";
import Tenants from "./pages/Tenants";
import Platform from "./pages/Platform";
import PlatformTenant from "./pages/PlatformTenant";
import Overview from "./pages/Overview";
import Contacts from "./pages/Contacts";
import Campaigns from "./pages/Campaigns";
import CampaignDetail from "./pages/CampaignDetail";
import Engagements from "./pages/Engagements";
import EngagementDetail from "./pages/EngagementDetail";
import Clients from "./pages/Clients";
import Domains from "./pages/Domains";
import Templates from "./pages/Templates";
import DraftsStudio from "./pages/DraftsStudio";
import PromptTemplates from "./pages/PromptTemplates";
import SendingProfiles from "./pages/SendingProfiles";
import AppProfiles from "./pages/AppProfiles";
import Approvals from "./pages/Approvals";
import Activity from "./pages/Activity";
import Recon from "./pages/Recon";
import Settings from "./pages/Settings";
import TenantOps from "./pages/TenantOps";

export default function App() {
  const { key, ready, isAdmin, isOperator } = useSession();

  if (!ready) {
    return <Spinner label="Starting…" />;
  }
  if (!key) {
    return <KeyGate />;
  }

  return (
    <Layout>
      <Routes>
        <Route path="/" element={<Navigate to="/overview" replace />} />
        <Route path="/overview" element={<Overview />} />
        <Route path="/campaigns" element={<Campaigns />} />
        <Route path="/campaigns/:id" element={<CampaignDetail />} />
        <Route path="/engagements" element={<Engagements />} />
        <Route path="/engagements/:id" element={<EngagementDetail />} />
        <Route path="/clients" element={<Clients />} />
        <Route path="/domains" element={<Domains />} />
        <Route path="/contacts" element={<Contacts />} />
        <Route path="/templates" element={<Templates />} />
        <Route path="/llm-studio" element={<DraftsStudio />} />
        <Route path="/prompt-templates" element={<PromptTemplates />} />
        <Route path="/sending-profiles" element={<SendingProfiles />} />
        <Route path="/profiles" element={<AppProfiles />} />
        <Route path="/approvals" element={<Approvals />} />
        <Route path="/activity" element={<Activity />} />
        <Route path="/recon" element={<Recon />} />
        <Route path="/settings" element={<Settings />} />
        <Route
          path="/tenant-ops"
          element={isOperator ? <TenantOps /> : <Navigate to="/overview" replace />}
        />
        <Route
          path="/tenants"
          element={isAdmin ? <Tenants /> : <Navigate to="/campaigns" replace />}
        />
        <Route
          path="/platform"
          element={isAdmin ? <Platform /> : <Navigate to="/overview" replace />}
        />
        <Route
          path="/platform/:id"
          element={isAdmin ? <PlatformTenant /> : <Navigate to="/overview" replace />}
        />
        <Route path="*" element={<Navigate to="/campaigns" replace />} />
      </Routes>
    </Layout>
  );
}
