import express from 'express';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import dotenv from 'dotenv';

dotenv.config();

const app = express();
app.use(express.json()); // для парсинга JSON тела запроса

const PORT = process.env.PORT || 3000;
const SECRET_KEY = process.env.JWT_SECRET;

// Хранилище пользователей (в реальном проекте – БД)
const users = [];

// ---------- 4. Регистрация пользователя ----------
app.post('/api/register', async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({ error: 'Имя пользователя и пароль обязательны' });
    }

    // Проверка, существует ли уже пользователь
    const existingUser = users.find(u => u.username === username);
    if (existingUser) {
      return res.status(409).json({ error: 'Пользователь уже существует' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const newUser = {
      id: users.length + 1,
      username,
      password: hashedPassword
    };
    users.push(newUser);

    res.status(201).json({ message: `Пользователь создан: ${username}` });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Внутренняя ошибка сервера' });
  }
});

// ---------- 5. Авторизация (логин) ----------
app.post('/api/login', async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({ error: 'Имя пользователя и пароль обязательны' });
    }

    const user = users.find(u => u.username === username);
    if (!user) {
      return res.status(401).json({ error: 'Неверный логин или пароль' });
    }

    const isPasswordValid = await bcrypt.compare(password, user.password);
    if (!isPasswordValid) {
      return res.status(401).json({ error: 'Неверный логин или пароль' });
    }

    const token = jwt.sign(
      { userId: user.id, username: user.username },
      SECRET_KEY,
      { expiresIn: '1h' }
    );

    res.json({ token });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Внутренняя ошибка сервера' });
  }
});

// ---------- 6. Middleware для проверки JWT ----------
const authJWT = (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader) {
    return res.status(401).json({ error: 'Нет доступа. Не авторизован!' });
  }

  const token = authHeader.split(' ')[1]; // ожидаем "Bearer <token>"
  if (!token) {
    return res.status(401).json({ error: 'Неверный формат токена' });
  }

  jwt.verify(token, SECRET_KEY, (err, decoded) => {
    if (err) {
      return res.status(403).json({ error: 'Токен не действителен!' });
    }
    req.user = decoded;
    next();
  });
};

// ---------- 7. Защищённый маршрут (профиль) ----------
app.get('/api/profile', authJWT, (req, res) => {
  res.json({
    message: 'Это защищённые данные',
    user: req.user
  });
});

// ---------- Запуск сервера ----------
app.listen(PORT, () => {
  console.log(`Сервер запущен на http://localhost:${PORT}`);
});