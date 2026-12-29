import {Schema,model} from "mongoose";
import { type } from "node:os";
import { lowercase, string, trim } from "zod";
import { required } from "zod/mini";

const userSchema=new Schema({

    email:{
        type:String,
        required:true,
        unique:true,
        lowercase:true,
        trim:true,
    },

    passwordHash:{
        type:String,
        reqired:true,

    },

    role:{
        type:String,
        enum:['user','admin',],
        default:"user"
    },

    isEmailVarified:{
        type:Boolean,
        default:false,
    },

    name:{
        type:String,
        required:true,

    },

    twoFactorEnabled:{
        type:Boolean,
        default:false,

    },

    twoFactorSecret:{
        type:String,
        default:undefined
    },

    tokenVersion:{
        type:Number,
        default:0
    },

    resetPasswordToken:{
        type:String,
        default:undefined //yo undefined haru sab lai user create garne bela false ma set gariyeko xa
    },

    resetPasswordExpires:{
        type:Date,
        default:undefined
    }

},{
    timestamps:true
})


 const User=model('User',userSchema)
 export default User