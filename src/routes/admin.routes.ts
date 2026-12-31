import { Request, Response, Router } from "express";
import requireRole from "../middleware/requireRole";
import requireAuth from "../middleware/requireAuth";
import User from "../models/user.model";
const router = Router();

// to see all users only admin can do this yes
//first check is the user is auth user not then check the role of user
router.get(
  "/users",
  requireAuth, //if you are not authenticated you will not go further
  requireRole("admin"), //it means you are auth user and came here but  this route can only access by admin
  async (_req: Request, res: Response) => {
    try {
      const users = await User.find(
        {}, //this means alist all user without any filter like name ,email nothing
        {
          email: 1, //these 1 means only retrive these data
          role: 1,
          isEmailVarified: 1,
          createdAt: 1,
        },
      ).sort({ createdAt: -1 }); // this sort the data based on newly created user first

      // the below is nothing we are just creating the new array of users to get more control like we can _id to id
      const result = users.map((u) => ({
        id: u.id,
        email: u.email,
        role: u.role,
        isEmailVarified: u.isEmailVarified,
        createdAt: u.createdAt,
      }));

      return res.json({
        users: result,
      });
    } catch (error) {
      console.log(error);
      return res.status(500).json({
        message: "Internal server error",
      });
    }
  },
);

export default router;
