import express from "express";
const router = express.Router();
import userController from "../controller/user.controller.js";


router.post("/register", userController.registerUser);
router.get("/get_me", userController.getMe);
router.get("/refresh_token", userController.refreshToken);
router.post("/login", userController.loginUser);
router.get("/logout_all", userController.logoutAllSessions);

export default router;  