import { Route, Routes } from 'react-router-dom';
import Layout from './components/Layout';
import RequireRole from './components/RequireRole';
import RequireScope from './components/RequireScope';
import Account from './pages/Account';
import { Activation, RequestReset, ResetPassword } from './pages/Access';
import Admin from './pages/Admin';
import Audit from './pages/Audit';
import AuthCallback from './pages/AuthCallback';
import Dashboard from './pages/Dashboard';
import DatasetDetail from './pages/DatasetDetail';
import Datasets from './pages/Datasets';
import Distributions from './pages/Distributions';
import ImportCsv from './pages/ImportCsv';
import Investigations from './pages/Investigations';
import Login from './pages/Login';
import MyCopy from './pages/MyCopy';
import Placeholder from './pages/Placeholder';
import Recipients from './pages/Recipients';
import Schema from './pages/Schema';

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/auth/callback" element={<AuthCallback />} />
      <Route path="/iam/activate" element={<Activation />} />
      <Route path="/activation" element={<Activation />} />
      <Route path="/reinitialisation" element={<ResetPassword />} />
      <Route path="/iam/reset" element={<ResetPassword />} />
      <Route path="/mot-de-passe-oublie" element={<RequestReset />} />
      <Route element={<RequireRole />}>
        <Route element={<Layout />}>
          <Route index element={<Dashboard />} />
          <Route element={<RequireRole roles={['owner']} />}>
            {/* Un scope par route métier (docs/contrat-protection-datasets.md) : une autorisation dédiée par opération. */}
            <Route element={<RequireScope scope="datasets:read" />}><Route path="datasets" element={<Datasets />} /></Route>
            <Route element={<RequireScope scope="datasets:import" />}>
              <Route path="datasets/import" element={<ImportCsv />} />
              <Route path="datasets/import/schema" element={<Schema />} />
            </Route>
            <Route path="datasets/:id" element={<DatasetDetail />} />
          </Route>
          <Route element={<RequireRole roles={['owner', 'manager']} />}>
            <Route path="distributions" element={<Distributions />} />
          </Route>
          <Route element={<RequireRole roles={['manager']} />}>
            <Route element={<RequireScope scope="recipients:manage" />}><Route path="recipients" element={<Recipients />} /></Route>
          </Route>
          <Route element={<RequireRole roles={['recipient']} />}>
            <Route element={<RequireScope scope="copies:download" />}><Route path="copies" element={<MyCopy />} /></Route>
          </Route>
          <Route element={<RequireRole roles={['investigator']} />}>
            <Route element={<RequireScope scope="investigations:run" />}><Route path="investigations" element={<Investigations />} /></Route>
          </Route>
          <Route element={<RequireRole roles={['admin']} permissions={['iam:admin']} />}>
            <Route element={<RequireScope scope="iam:admin" />}><Route path="admin" element={<Admin />} /></Route>
          </Route>
          <Route element={<RequireRole roles={['auditor']} />}>
            <Route element={<RequireScope scope="audit:read" />}><Route path="audit" element={<Audit />} /></Route>
          </Route>
          <Route path="account" element={<Account />} />
          <Route path="*" element={<Placeholder title="Page introuvable" bf="404" />} />
        </Route>
      </Route>
    </Routes>
  );
}
