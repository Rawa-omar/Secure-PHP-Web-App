-- phpMyAdmin SQL Dump
-- version 5.2.3
-- https://www.phpmyadmin.net/
--
-- مضيف: 127.0.0.1
-- وقت الجيل: 12 نوفمبر 2026 الساعة 16:43
-- إصدار الخادم: 10.11.16-MariaDB
-- نسخة PHP: 8.3.36

-- Set how MySQL handles AUTO_INCREMENT values
SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";
-- Start a transaction so the database changes are handled together
START TRANSACTION;
-- Set the time zone used during this import
SET time_zone = "+00:00";


/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!40101 SET NAMES utf8mb4 */;

--
-- قاعدة بيانات: `secure_app`
--

-- --------------------------------------------------------

--
-- بنية الجدول `users`
--
-- Store each user's account and registration details
CREATE TABLE `users` (
  `id` int(11) NOT NULL, -- Unique ID for each user
  `name` varchar(100) NOT NULL, -- User's full name
  `mobile` varchar(20) NOT NULL, -- User's mobile number
  `email` varchar(150) NOT NULL, -- User's email address
  `password` varchar(255) NOT NULL, -- Hashed user password
  `register_day_time` datetime DEFAULT current_timestamp() -- Save the registration date and time automatically
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
 

-- Store login attempts to help track repeated failed logins
 CREATE TABLE `login_attempts` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `email` varchar(150) NOT NULL, -- Email entered during the login attempt
  `ip` varchar(45) NOT NULL, -- IP address used for the attempt
  `attempted_at` datetime NOT NULL, -- Date and time of the attempt
  PRIMARY KEY (`id`), -- Give each login attempt a unique ID
  KEY `email` (`email`,`ip`,`attempted_at`) -- Help find attempts by email, IP, and time
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- Store login attempts to help track repeated failed logins
CREATE TABLE login_lockouts (
    email VARCHAR(254) NOT NULL,
    ip VARCHAR(45) NOT NULL,
    locked_until DATETIME NOT NULL, -- Time when the login block ends
    PRIMARY KEY (email, ip)
);

-- Security event log: login_success, login_failed, login_blocked, csrf_failed, logout, session_timeout
-- Store important security events for user accounts
  CREATE TABLE `security_log` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `user_id` int(11) DEFAULT NULL, -- User ID, if the event belongs to a registered user
  `email` varchar(150) DEFAULT NULL, -- Email related to the event
  `event` varchar(30) NOT NULL, -- Type of event, such as login_failed or logout
  `ip` varchar(45) NOT NULL, -- IP address where the event happened
  `user_agent` varchar(255) DEFAULT NULL,  -- Browser or device information
  `created_at` datetime NOT NULL,  -- Date and time when the event happened
  PRIMARY KEY (`id`),
  KEY `user_event` (`user_id`,`event`), -- Help search events by user and event type
  KEY `email` (`email`) -- Help search security events by email
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
--
-- إرجاع أو استيراد بيانات الجدول `users`
--

--
-- Indexes for dumped tables
--

--
-- فهارس للجدول `users`
--
-- Set the user ID as the primary key and make each email address unique
ALTER TABLE `users`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `email` (`email`);

--
-- AUTO_INCREMENT for dumped tables
--

--
-- AUTO_INCREMENT for table `users`
--
-- Make the user ID increase automatically for each new account
ALTER TABLE `users`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT;
  
-- Finish the database transaction
COMMIT;

/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
