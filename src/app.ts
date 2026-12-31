import express from "express";
import cookieParser from "cookie-parser";
import { timeStamp } from "console";
import authRouter from "./routes/auth.routes";
import userRouter from "./routes/user.routes";
import adminRouter from "./routes/admin.routes";
const app = express();

app.use(express.json());

app.use(cookieParser());

app.get("/health", (_req, res) => {
  return res
    .status(200)
    .json({ status: "ok", timeStamp: new Date().toISOString() });
});

app.use("/auth", authRouter);
app.use("/user", userRouter);
app.use("/admin", adminRouter);
export default app;
