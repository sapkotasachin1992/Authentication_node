//authorization based on roles

import { NextFunction, Request, Response } from "express";

function requireRole(role: "user" | "admin") {
  return (req: Request, res: Response, next: NextFunction) => {
    const authReq = req as any;
    const authUser = authReq.user;

    if (!authUser) {
      return res.status(401).json({
        message: "You are not authenticated user, can't enter the page",
      });
    }

    if (authUser.role !== role) {
      return res.status(403).json({
        message: "You do not have correct role to access this route",
      });
    }

    //we reach here means user have correct role so continue
    next();
  };
}

export default requireRole;
