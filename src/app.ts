import express from "express"
import cookieParser from "cookie-parser";
import { timeStamp } from "console";

const app=express();


app.use(express.json())

app.use(cookieParser())

app.get('/health',(_req,res)=>{
   return res.status(200).json({status:"ok",timeStamp:new Date().toISOString()})
})


export default app 