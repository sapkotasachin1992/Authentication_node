import jwt from "jsonwebtoken"

export function createAccessToken(
    userId:string,
    role:'user' | 'admin',
    tokenVersion:number
){

    const payload={sub:userId,role,tokenVersion}
}