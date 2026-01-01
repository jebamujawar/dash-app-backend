import express from "express";
import cors from "cors";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import mongoose from "mongoose";
import dotenv from "dotenv";

dotenv.config();

const app = express();
app.use(cors());
app.use(express.json());

const PORT = process.env.PORT || 5000;
const SECRET = process.env.SECRET || "secret";

mongoose.connect(process.env.MONGO_URI)
  .then(()=>console.log("MongoDB connected"))
  .catch(err=>console.error(err));

const userSchema = new mongoose.Schema({
  username: { type: String, unique: true },
  password: String
});

const User = mongoose.model("User", userSchema);

// Auth middleware
const auth = (req, res, next)=>{
  const token = req.headers["authorization"];
  if(!token) return res.status(401).json({message:"No token"});

  try{
    const decoded = jwt.verify(token.split(" ")[1], SECRET);
    req.user = decoded;
    next();
  }catch{
    res.status(401).json({message:"Invalid token"});
  }
};

// Signup
app.post("/signup", async (req,res)=>{
  const {username,password} = req.body;
  if(!username || !password) return res.status(400).json({message:"Username & password required"});
  const exists = await User.findOne({username});
  if(exists) return res.status(400).json({message:"User exists"});
  const hashed = await bcrypt.hash(password,10);
  await User.create({username,password:hashed});
  res.json({message:"Signup successful"});
});

// Login
app.post("/login", async (req,res)=>{
  const {username,password} = req.body;
  const user = await User.findOne({username});
  if(!user) return res.status(400).json({message:"Invalid credentials"});
  const match = await bcrypt.compare(password,user.password);
  if(!match) return res.status(400).json({message:"Invalid credentials"});
  const token = jwt.sign({id:user._id, username}, SECRET, {expiresIn:"1h"});
  res.json({token});
});

// Get all users
app.get("/users", auth, async (req,res)=>{
  const users = await User.find().select("username -_id");
  res.json(users);
});

// Update user
app.put("/users/:username", auth, async (req,res)=>{
  const {username} = req.params;
  const {newUsername} = req.body;
  const user = await User.findOne({username});
  if(!user) return res.status(404).json({message:"User not found"});
  user.username = newUsername;
  await user.save();
  res.json({message:"User updated"});
});

// Delete user
app.delete("/users/:username", auth, async (req,res)=>{
  const {username} = req.params;
  await User.deleteOne({username});
  res.json({message:"User deleted"});
});

app.listen(PORT, ()=>console.log(`Server running on port ${PORT}`));
