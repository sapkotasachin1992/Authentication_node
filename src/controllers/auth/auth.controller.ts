import { raw, Request, Response } from "express";
import {
  forgetPasswordSchema,
  loginSchema,
  registerSchema,
} from "./auth.schema";
import User from "../../models/user.model";
import bcrypt from "bcryptjs";
import { comparePassword, hashPassword } from "../../lib/hash";
import jwt from "jsonwebtoken";
import { sendEmail } from "../../lib/email";
import {
  createAccessToken,
  createRefreshToken,
  verifyRefreshToken,
} from "../../lib/token";
import { syncBuiltinESMExports } from "node:module";

import crypto from "crypto";

function getAppUrl() {
  return process.env.APP_URL || `http://localhost:${process.env.PORT}`;
}

export async function registerHandler(req: Request, res: Response) {
  try {
    const result = registerSchema.safeParse(req.body); //now it will validate the data comming from reql.body.

    if (!result.success)
      return res.status(400).json({
        message: "Invalid data",
        errors: result.error.flatten(),
      });

    const { name, email, password } = result.data;

    const normalizedEmail = email.toLowerCase().trim();

    const existingUser = await User.findOne({ email: normalizedEmail });

    if (existingUser) {
      return res.status(409).json({
        message: "Email is already in use ! please try with differnt email",
      });
    }

    const passwordHash = await hashPassword(password);

    const newlyCreatedUser = await User.create({
      email: normalizedEmail,
      passwordHash,
      role: "user",
      isEmailVarified: false, //we will only mark this as true after user verifed their email
      twoFactorEnabled: false,
      name,
    });

    //email verification part

    const verifyToken = jwt.sign(
      {
        sub: newlyCreatedUser.id,
      },
      process.env.JWT_ACCESS_SECRET!,
      { expiresIn: "1d" },
    );

    //creating a verified url on which user will click to verifiy the email
    const verifyUrl = `${getAppUrl()}/auth/verify-email?token=${verifyToken}`;

    await sendEmail(
      newlyCreatedUser.email,
      "verify your email",
      `
            <p>Please verify your Email by clicking this link</p>
            <p><a href='${verifyUrl}'>${verifyUrl}</a></p>
            `,
    );

    return res.status(201).json({
      message: "user registered",
      user: {
        id: newlyCreatedUser.id,
        email: newlyCreatedUser.email,
        role: newlyCreatedUser.role,
        isEmailVerified: newlyCreatedUser.isEmailVarified,
        name,
      },
    });
  } catch (error) {
    console.log(error);
    return res.status(500).json({
      message: "Internal server error",
    });
  }
}

export async function verifyEmailHanlder(req: Request, res: Response) {
  const token = req.query.token as string | undefined;

  if (!token) {
    return res.status(400).json({
      message: "verification token is missing",
    });
  }

  try {
    const payload = jwt.verify(token, process.env.JWT_ACCESS_SECRET!) as {
      sub: string;
    };

    if (!payload) {
      return res.status(400).json({
        message: "Payload not found",
      });
    }

    const user = await User.findById(payload.sub);

    if (!user) {
      return res.status(400).json({
        message: "user not found",
      });
    }

    if (user.isEmailVarified) {
      return res.json({ message: "Email is already verifed" });
    }
    user.isEmailVarified = true;
    await user.save();
    return res.json({ message: "Email is now verifed" });
  } catch (error) {
    console.log(error);
    return res.status(500).json({
      message: "Internal server error",
    });
  }
}

export async function loginHandler(req: Request, res: Response) {
  try {
    const result = loginSchema.safeParse(req.body); //now it will validate the data comming from reql.body.

    if (!result.success)
      return res.status(400).json({
        message: "Invalid data",
        errors: result.error.flatten(),
      });

    const { email, password } = result.data;
    const normalizedEmail = email.toLowerCase().trim();

    const user = await User.findOne({ email: normalizedEmail });
    if (!user) {
      return res.status(400).json({
        message: "Incorrect email or password",
      });
    }
    //   checkin whether password exit or not so that typescript doesnot warn
    if (!user?.passwordHash) {
      throw new Error("user password hash not found");
    }

    const ok = await comparePassword(password, user.passwordHash);
    if (!ok) {
      return res.status(400).json({
        message: "Incorrect email or password",
      });
    }

    if (!user.isEmailVarified) {
      return res.status(403).json({
        message: "Verify Email to login",
      });
    }
    const accessToken = createAccessToken(
      user.id,
      user.role,
      user.tokenVersion,
    );
    const refreshToken = createRefreshToken(user.id, user.tokenVersion);

    const isProd = process.env.NODE_ENV == "production";

    res.cookie("refreshToken", refreshToken, {
      httpOnly: true,
      secure: isProd,
      sameSite: "lax",
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });

    return res.status(200).json({
      message: "Login is succesfully done",
      accessToken,
      user: {
        id: user.id,
        email: user.email,
        role: user.role,
        isEmailVerified: user.isEmailVarified,
        twoFactorEnabled: user.twoFactorEnabled,
      },
    });
  } catch (error) {
    console.log(error);
    return res.status(500).json({
      message: "Internal server error",
    });
  }
}

export async function refreshHandler(req: Request, res: Response) {
  try {
    const token = req.cookies?.refreshToken as string | undefined;

    if (!token) {
      return res.status(401).json({
        message: "Refresh token missing",
      });
    }
    const payload = verifyRefreshToken(token);
    const user = await User.findById(payload.sub);
    if (!user) {
      return res.status(401).json({ message: "user not found" });
    }

    if (user.tokenVersion !== payload.tokenVersion) {
      return res.status(401).json({ message: "refresh token invalidated" });
    }
    //creating new access token
    const newAccessToken = createAccessToken(
      user.id,
      user.role,
      user.tokenVersion,
    );

    //creating new refresh token
    const newRefreshToken = createRefreshToken(user.id, user.tokenVersion);

    const isProd = process.env.NODE_ENV == "production";

    res.cookie("refreshToken", newRefreshToken, {
      httpOnly: true,
      secure: isProd,
      sameSite: "lax",
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });
    return res.status(200).json({
      message: "Token refreshed",
      accessToken: newAccessToken,
      user: {
        id: user.id,
        email: user.email,
        role: user.role,
        isEmailVerified: user.isEmailVarified,
        twoFactorEnabled: user.twoFactorEnabled,
      },
    });
  } catch (error) {
    console.log(error);
    return res.status(500).json({
      message: "Internal server error",
    });
  }
}

export async function logoutHandler(req: Request, res: Response) {
  try {
    const token = req.cookies?.refreshToken as string | undefined;

    if (!token) {
      return res.status(400).json({ message: "user already loggedout" });
    }
    res.clearCookie("refreshToken", { path: "/" });

    return res.status(200).json({ message: "Logged out " });
  } catch (error) {
    console.log(error);
    return res.status(500).json({
      message: "Internal server error",
    });
  }
}

export async function forgotPasswordHandler(req: Request, res: Response) {
  try {
    //when you click forget it ask for email thrugh which a link is send to reset password

    const result = forgetPasswordSchema.safeParse(req.body);

    if (!result.success)
      return res.status(400).json({
        message: "Invalid data",
        errors: result.error.flatten(),
      });

    const { email } = result.data;

    const normalizedEmail = email.toLowerCase().trim();

    const user = await User.findOne({ email: normalizedEmail });

    if (!user) {
      return res.status(400).json({
        message:
          "If an account with this email exits , a reset link is send via mail",
      });
    }
    const rawToken = crypto.randomBytes(32).toString("hex");
    const tokenHash = crypto
      .createHash("sha256")
      .update(rawToken)
      .digest("hex");

    user.resetPasswordToken = tokenHash;
    user.resetPasswordExpires = new Date(Date.now() + 15 * 60 * 1000); //reset pass link expires in 15 min
    await user.save();

    const resetUrl = `${getAppUrl()}/auth/reset-password?token=${rawToken}`;
    await sendEmail(
      user.email,
      "Reset your Password",
      `
        <p>Password Reset Request.Click the link below to reset Password
         <p><a href="${resetUrl}">${resetUrl}</a></p>
        </p>
        `,
    );

    return res.status(400).json({
      message:
        "If an account with this email exits , a reset link is send via mail",
    });
  } catch (error) {
    console.log(error);
    return res.status(500).json({
      message: "Internal server error",
    });
  }
}

//now after clicking that reset pass link the handler is here
export async function resetPasswordHandler(req: Request, res: Response) {
  const { token, password } = req.body as { token?: string; password?: string };
  if (!token) {
    return res.status(400).json({
      message: "reset token is missing",
    });
  }
  if (!password || password.length < 6) {
    return res.status(400).json({
      message: "Provide valid password with more than 6 char long",
    });
  }
  try {
    const tokenHash = crypto.createHash("sha256").update(token).digest("hex"); //now this becomes same as we save in db in above controller . now we can match this with that is already in db
    // find the user that is matching this token and also not expired

    const user = await User.findOne({
      resetPasswordToken: tokenHash,
      resetPasswordExpires: { $gt: new Date() }, //the expire time that is saved in db should be greater than curren time which means it is not expired.after 15min it will be small than current time which means it is expired and we will not get user.
    });

    if (!user) {
      return res.status(400).json({
        message: "Invalid or expired token",
      });
    }

    //now if everything is ok we will hash the new password we received
    const newPasswordHash = await hashPassword(password);
    //new pass cannot be same as old
    const isNewPassSame = await comparePassword(password, user.passwordHash!);
    if (isNewPassSame) {
      return res.status(400).json({
        message: "new password can't be same as old",
      });
    }
    user.passwordHash = newPasswordHash;
    //now clear resetpasswordtoken and expires data from user db
    user.resetPasswordToken = undefined;
    user.resetPasswordExpires = undefined;

    user.tokenVersion = user.tokenVersion + 1;
    await user.save();

    return res.status(201).json({
      message: "Password reset successfully",
    });
  } catch (error) {
    console.log(error);
    return res.status(500).json({
      message: "Internal server error",
    });
  }
}
