import app from "./app";
import { connectDb } from "./config/db";
import http from "http"
import dotenv from "dotenv"
dotenv.config();

async function startServer(){
    await connectDb()
    const server=http.createServer(app)
    server.listen(process.env.PORT,()=>{
        console.log("node server started");
    })
}

startServer().catch(err=>{
    console.error("Error while starting server",err)
    process.exit(1)
})