CREATE TYPE project_status AS ENUM ('active', 'archived');

CREATE TABLE public.orgs (
  id uuid PRIMARY KEY,
  name text NOT NULL
);

CREATE TABLE public.memberships (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL,
  org_id uuid NOT NULL REFERENCES public.orgs(id),
  active boolean NOT NULL DEFAULT true
);

CREATE TABLE public.projects (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL REFERENCES public.orgs(id),
  name text NOT NULL,
  status project_status NOT NULL
);

CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  owner_id uuid NOT NULL,
  amount integer NOT NULL CHECK (amount >= 0),
  customer_email text NOT NULL
);

CREATE POLICY "projects_member_read" ON public.projects
  FOR SELECT
  USING (org_id IN (SELECT org_id FROM memberships WHERE user_id = auth.uid() AND active));
