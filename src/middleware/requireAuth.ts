import { NextFunction, Request, Response } from "express";
import { verifyAccessToken } from "../lib/token";
import User from "../models/user.model";

//now putting restriction for unauthorized person.

async function requireAuth(req: Request, res: Response, next: NextFunction) {
  //token helps us to undertand who the user is and their role

  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({
      message: "You are not authenticated user, can't enter the page",
    });
  }
  const token = authHeader.split(" ")[1];

  try {
    const payload = verifyAccessToken(token);
    const user = await User.findById(payload.sub);
    if (!user) {
      return res.status(401).json({
        message: "user not found,can't access",
      });
    }

    //checking the token version whether it is invalidated or not
    if (user.tokenVersion !== payload.tokenVersion) {
      return res.status(401).json({
        message: "Token invalidated",
      });
    }
    //ataching the user with req object

    const authReq = req as any;
    authReq.user = {
      id: user.id,
      email: user.email,
      name: user.name,
      role: user.role,
      isEmailVerified: user.isEmailVarified,
    };

    next();
  } catch (error) {
    return res.status(401).json({
      message: "Invalid token or server error ",
    });
  }
}

export default requireAuth;
