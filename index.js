const express = require("express");
const app = express();
const path = require("path");
const cookieParser = require("cookie-parser");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

const User = require("./model/user");
const Post = require("./model/post");

app.set("view engine", "ejs");
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, "public")));


const mongoose = require("mongoose");

mongoose.connect("mongodb://127.0.0.1:27017/mydatabase")
.then(() => console.log("MongoDB Connected"))
.catch(err => console.log(err));

// ====================
// AUTH MIDDLEWARE
// ====================

async function isLoggedIn(req, res, next) {
    const token = req.cookies.token;

    if (!token) {
        return res.redirect("/login");
    }

    try {
        const decoded = jwt.verify(token, "secretkey");

        const user = await User.findById(decoded.id);

        if (!user) {
            return res.redirect("/login");
        }

        req.user = user;
        next();

    } catch (err) {
        return res.redirect("/login");
    }
}


// ====================
// HOME
// ====================

app.get("/", (req, res) => {
    res.render("register");
});



// ====================
// REGISTER USER
// ====================

app.post("/register", async (req, res) => {

    console.log("Register Body:", req.body);

    const hash = await bcrypt.hash(req.body.password, 10);

    const user = await User.create({
        username: req.body.username,
        email: req.body.email,
        password: hash
    });

    console.log("Created User:", user);

    res.redirect("/login");
});

// ====================
// LOGIN PAGE
// ====================

app.get("/login", (req, res) => {
    res.render("login");
});


// ====================
// LOGIN USER
// ====================


app.post("/login", async (req, res) => {

    const { email, password } = req.body;

    const user = await User.findOne({ email });

  if (!user) {
    return res.render("register", {
        message: "User does not exist. Please register first."
    });
}

    const result = await bcrypt.compare(password, user.password);

    if (!result) {
        return res.send("Wrong password");
    }

    const token = jwt.sign(
        { id: user._id },
        "secretkey"
    );

    res.cookie("token", token);

    res.redirect("/createPost");
});

// ====================
// LOGOUT
// ====================

app.get("/logout", (req, res) => {

    res.cookie("token", "");

    res.redirect("/login");
});


app.get("/allusers", async (req, res) => {
    const users = await User.find();
    res.json(users);
});

// ====================
// SHOW POSTS
// ====================

app.get("/posts", isLoggedIn, async (req, res) => {

    const posts = await Post.find()
        .populate("user");

    res.render("posts", {
        posts,
        currentUser: req.user
    });
});


// ====================
// CREATE POST PAGE
// ====================

app.get("/createPost", isLoggedIn, (req, res) => {

    res.render("createPost", {
        currentUser: req.user
    });
});


// ====================
// CREATE POST
// ====================
app.post("/createPost", isLoggedIn, async (req, res) => {

    const post = await Post.create({
        title: req.body.title,
        content: req.body.content,
        user: req.user._id
    });

    req.user.posts.push(post._id);
    await req.user.save();

    res.redirect("/posts");
});



// ====================
// USER PROFILE
// ====================

app.get("/profile", isLoggedIn, async (req, res) => {

    const user = await User.findById(req.user._id)
        .populate("posts");

    res.render("users", {
        user
    });
});


// ====================
// DELETE POST
// ====================

app.get("/deletePost/:id", isLoggedIn, async (req, res) => {

    const post = await Post.findById(req.params.id);

    if (!post) {
        return res.send("Post not found");
    }

    if (post.user.toString() !== req.user._id.toString()) {
        return res.send("Unauthorized");
    }

    await Post.findByIdAndDelete(req.params.id);

    res.redirect("/posts");
});

app.get("/like/:id", isLoggedIn, async (req, res) => {

    const post = await Post.findById(req.params.id);

    if (!post) {
        return res.send("Post not found");
    }

    const userId = req.user._id.toString();

    if (post.likes.includes(userId)) {

        // Unlike
        post.likes = post.likes.filter(
            id => id.toString() !== userId
        );

    } else {

        // Like
        post.likes.push(req.user._id);
    }

    await post.save();

    res.redirect("/posts");
});

app.get("/deleteUser/:id", async (req, res) => {

    await User.findByIdAndDelete(req.params.id);

    res.redirect("/");
});


app.get("/deleteUser/:id", async (req, res) => {

    const user = await User.findById(req.params.id);

    if (!user) {
        return res.send("User not found");
    }

    await Post.deleteMany({
        user: user._id
    });

    await User.findByIdAndDelete(user._id);

    res.redirect("/");
});

app.post("/deleteAccount", isLoggedIn, async (req, res) => {

    await Post.deleteMany({
        user: req.user._id
    });

    await User.findByIdAndDelete(req.user._id);

    res.clearCookie("token");

    res.redirect("/");
});

app.get("/delete", isLoggedIn, (req, res) => {
    res.render("delete");
});


app.get("/logout", (req, res) => {
    res.clearCookie("token");
    res.redirect("/login");
});


// ====================
// SERVER
// ====================


app.listen(3000, () => {
    console.log("Server Running on Port 3000");
});