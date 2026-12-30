
import {Router} from "express"
import { loginHandler, logoutHandler, refreshHandler, registerHandler, verifyEmailHanlder } from "../controllers/auth/auth.controller";

const router =Router();

router.post('/register',registerHandler)
router.post('/login',loginHandler)
router.get("/verify-email",verifyEmailHanlder)
router.post("/refresh",refreshHandler)
router.post("/logout",logoutHandler)
export default router;