export interface RouteRequest {
  params: Record<string, string>;
  query: Record<string, string>;
  actorId: string;
  role: string;
}

export function registerProjectRoutes(router: {
  get: (path: string, handler: (req: RouteRequest) => Promise<unknown>) => void;
}) {
  router.get("/projects/:id", async (req) => {
    return { projectId: req.params["id"], actorId: req.actorId };
  });

  router.get("/orgs/:orgId/projects", async (req) => {
    return {
      orgId: req.params["orgId"],
      limit: Number(req.query["limit"] ?? "20"),
      offset: Number(req.query["offset"] ?? "0"),
    };
  });
}
