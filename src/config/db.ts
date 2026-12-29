import mongoose from "mongoose";


 export async function connectDb(){
    const mongoUrl=process.env.MONGO_URI
    try {
        if(!mongoUrl) throw new Error("mongo url missing");
        await mongoose.connect(mongoUrl!);
        console.log("MongoDb connection Successfull ");
    } catch (error) {
        console.log(error);
        process.exit(1)
    }
}