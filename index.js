const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 5000;

app.use(express.json());

app.get('/', (req, res) => {
  res.send('User Authentication System is running');
});


const users = [];

app.post('/signup', async (req, res) => {
  const { username, password } = req.body;

 
  if (!username || !password) {
    return res.status(400).json({ message: 'Username and password required' });
  }

 
  const userExists = users.find(user => user.username === username);
  if (userExists) {
    return res.status(400).json({ message: 'Username already taken' });
  }

  try {
   
    const hashedPassword = await bcrypt.hash(password, 10);

    users.push({ username, password: hashedPassword });

    res.status(201).json({ message: 'User created successfully' });
  } catch (error) {
    res.status(500).json({ message: 'Error creating user' });
  }
});
app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});



app.post('/login', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ message: 'Username and password required' });
  }

  const user = users.find(user => user.username === username);
  if (!user) {
    return res.status(400).json({ message: 'Invalid username or password' });
  }

  try {
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(400).json({ message: 'Invalid username or password' });
    }

    const token = jwt.sign(
    {username: user.username}, process.env.JWT_SECRET, {expiresIn: '1hr'}
    );

    res.status(200).json({ message: 'Login successful', token: token });

  } catch (error) {
    res.status(500).json({ message: 'Error logging in' });
  }
  
});

function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1]; 

  if (!token) {
    return res.status(401).json({message: 'token missing'});
  }

  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({message: 'invalid token'});}

    req.user = user; 
    next();
  });
}

app.get('/protected', authenticateToken, (req, res) => {
  res.json({ message: ` ${req.user.username} accessed a protected route!` });
});

app.post('/logout', (req, res) => {
  res.status(200).json({ message: 'Logout successful. Delete token on client.' });
});
