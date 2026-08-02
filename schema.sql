-- Database creation
CREATE DATABASE IF NOT EXISTS forensic_db;
USE forensic_db;

-- Table `login`
CREATE TABLE IF NOT EXISTS `login` (
  `login_id` INT(11) NOT NULL AUTO_INCREMENT,
  `user_name` VARCHAR(25) NOT NULL,
  `password` VARCHAR(255) NOT NULL,
  `type` VARCHAR(30) NOT NULL,
  `status` VARCHAR(30) DEFAULT 'approved',
  `failed_attempts` INT(11) DEFAULT 0,
  `locked_until` DATETIME DEFAULT NULL,
  PRIMARY KEY (`login_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Table `police_station`
CREATE TABLE IF NOT EXISTS `police_station` (
  `station_id` INT(11) NOT NULL AUTO_INCREMENT,
  `station_name` VARCHAR(35) NOT NULL,
  `place` VARCHAR(50) NOT NULL,
  `post` VARCHAR(50) NOT NULL,
  `pin` INT(11) NOT NULL,
  `district` VARCHAR(30) NOT NULL,
  `state` VARCHAR(30) NOT NULL,
  `phone_no` VARCHAR(20) NOT NULL,
  `email_id` VARCHAR(50) NOT NULL,
  `login_id` INT(11) NOT NULL,
  PRIMARY KEY (`station_id`),
  FOREIGN KEY (`login_id`) REFERENCES `login`(`login_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Table `hospital`
CREATE TABLE IF NOT EXISTS `hospital` (
  `hospital_id` INT(11) NOT NULL AUTO_INCREMENT,
  `name` VARCHAR(60) NOT NULL,
  `place` VARCHAR(50) NOT NULL,
  `post` VARCHAR(50) NOT NULL,
  `pin` INT(11) NOT NULL,
  `district` VARCHAR(60) NOT NULL,
  `state` VARCHAR(60) NOT NULL,
  `phone_no` VARCHAR(20) NOT NULL,
  `email_id` VARCHAR(60) NOT NULL,
  `login_id` INT(11) NOT NULL,
  PRIMARY KEY (`hospital_id`),
  FOREIGN KEY (`login_id`) REFERENCES `login`(`login_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Table `doctor`
CREATE TABLE IF NOT EXISTS `doctor` (
  `doctor_id` INT(11) NOT NULL AUTO_INCREMENT,
  `name` VARCHAR(60) NOT NULL,
  `photo` VARCHAR(255) DEFAULT NULL,
  `qualification` VARCHAR(60) NOT NULL,
  `experience` VARCHAR(60) NOT NULL,
  `dob` DATE NOT NULL,
  `place` VARCHAR(60) NOT NULL,
  `pin` INT(11) NOT NULL,
  `post` VARCHAR(60) NOT NULL,
  `district` VARCHAR(60) NOT NULL,
  `state` VARCHAR(60) NOT NULL,
  `phone_no` VARCHAR(20) NOT NULL,
  `email_id` VARCHAR(60) NOT NULL,
  `department` VARCHAR(60) NOT NULL,
  `login_id` INT(11) NOT NULL,
  `hospital_id` INT(11) NOT NULL,
  PRIMARY KEY (`doctor_id`),
  FOREIGN KEY (`login_id`) REFERENCES `login`(`login_id`) ON DELETE CASCADE,
  FOREIGN KEY (`hospital_id`) REFERENCES `hospital`(`hospital_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Table `crime`
CREATE TABLE IF NOT EXISTS `crime` (
  `crime_id` INT(11) NOT NULL AUTO_INCREMENT,
  `crime_type` VARCHAR(60) NOT NULL,
  `station_id` INT(11) NOT NULL,
  `date_of_crime` DATE NOT NULL,
  `description` VARCHAR(255) NOT NULL,
  `fir_no` INT(11) NOT NULL,
  `venue_place` VARCHAR(60) NOT NULL,
  `venue_city` VARCHAR(60) NOT NULL,
  `venue_state` VARCHAR(60) NOT NULL,
  PRIMARY KEY (`crime_id`),
  FOREIGN KEY (`station_id`) REFERENCES `police_station`(`station_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Table `lab`
CREATE TABLE IF NOT EXISTS `lab` (
  `lab_id` INT(11) NOT NULL AUTO_INCREMENT,
  `hospital_id` INT(11) NOT NULL,
  `name` VARCHAR(60) NOT NULL,
  `phone_no` VARCHAR(20) NOT NULL,
  `email_id` VARCHAR(60) NOT NULL,
  `login_id` INT(11) NOT NULL,
  PRIMARY KEY (`lab_id`),
  FOREIGN KEY (`hospital_id`) REFERENCES `hospital`(`hospital_id`) ON DELETE CASCADE,
  FOREIGN KEY (`login_id`) REFERENCES `login`(`login_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Table `forensic_report_request`
CREATE TABLE IF NOT EXISTS `forensic_report_request` (
  `forensic_report_request_id` INT(11) NOT NULL AUTO_INCREMENT,
  `station_id` INT(11) NOT NULL,
  `crime_id` INT(11) NOT NULL,
  `hospital_id` INT(11) NOT NULL,
  `status` VARCHAR(30) DEFAULT 'pending',
  PRIMARY KEY (`forensic_report_request_id`),
  FOREIGN KEY (`station_id`) REFERENCES `police_station`(`station_id`) ON DELETE CASCADE,
  FOREIGN KEY (`crime_id`) REFERENCES `crime`(`crime_id`) ON DELETE CASCADE,
  FOREIGN KEY (`hospital_id`) REFERENCES `hospital`(`hospital_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Table `report`
CREATE TABLE IF NOT EXISTS `report` (
  `report_id` INT(11) NOT NULL AUTO_INCREMENT,
  `crime_id` INT(11) NOT NULL,
  `lab_id` INT(11) NOT NULL,
  `file_name` VARCHAR(255) NOT NULL,
  `status` VARCHAR(30) NOT NULL,
  PRIMARY KEY (`report_id`),
  FOREIGN KEY (`crime_id`) REFERENCES `crime`(`crime_id`) ON DELETE CASCADE,
  FOREIGN KEY (`lab_id`) REFERENCES `lab`(`lab_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Table `allocated_report`
CREATE TABLE IF NOT EXISTS `allocated_report` (
  `allocated_report_id` INT(11) NOT NULL AUTO_INCREMENT,
  `doctor_id` INT(11) NOT NULL,
  `report_id` INT(11) NOT NULL,
  `allocated_date` DATE NOT NULL,
  `status` VARCHAR(30) NOT NULL,
  PRIMARY KEY (`allocated_report_id`),
  FOREIGN KEY (`doctor_id`) REFERENCES `doctor`(`doctor_id`) ON DELETE CASCADE,
  FOREIGN KEY (`report_id`) REFERENCES `report`(`report_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Table `reports_verified`
CREATE TABLE IF NOT EXISTS `reports_verified` (
  `reports_verified_id` INT(11) NOT NULL AUTO_INCREMENT,
  `allocate_report_id` INT(11) NOT NULL,
  `status` VARCHAR(100) NOT NULL,
  PRIMARY KEY (`reports_verified_id`),
  FOREIGN KEY (`allocate_report_id`) REFERENCES `allocated_report`(`allocated_report_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Table `hosplaballocation`
CREATE TABLE IF NOT EXISTS `hosplaballocation` (
  `id` INT(11) NOT NULL AUTO_INCREMENT,
  `case_id` INT(11) NOT NULL,
  `lab_id` INT(11) NOT NULL,
  `status` VARCHAR(30) DEFAULT 'allocated',
  PRIMARY KEY (`id`),
  FOREIGN KEY (`case_id`) REFERENCES `crime`(`crime_id`) ON DELETE CASCADE,
  FOREIGN KEY (`lab_id`) REFERENCES `lab`(`lab_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Table `audit_logs`
CREATE TABLE IF NOT EXISTS `audit_logs` (
  `log_id` INT(11) NOT NULL AUTO_INCREMENT,
  `login_id` INT(11) DEFAULT NULL,
  `action` VARCHAR(255) NOT NULL,
  `ip_address` VARCHAR(45) DEFAULT NULL,
  `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`log_id`),
  FOREIGN KEY (`login_id`) REFERENCES `login`(`login_id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Table `notifications`
CREATE TABLE IF NOT EXISTS `notifications` (
  `notification_id` INT(11) NOT NULL AUTO_INCREMENT,
  `login_id` INT(11) NOT NULL,
  `message` VARCHAR(255) NOT NULL,
  `is_read` BOOLEAN DEFAULT FALSE,
  `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`notification_id`),
  FOREIGN KEY (`login_id`) REFERENCES `login`(`login_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Table `sessions`
CREATE TABLE IF NOT EXISTS `sessions` (
  `session_id` VARCHAR(255) NOT NULL,
  `login_id` INT(11) NOT NULL,
  `token` TEXT NOT NULL,
  `expires_at` DATETIME NOT NULL,
  `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`session_id`),
  FOREIGN KEY (`login_id`) REFERENCES `login`(`login_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;


-- Seed Data
-- Note: Replace password hash with an actual hash (e.g. werkzeug default) for 'admin' -> password: 'admin'
-- Hash for 'admin' is scrypt:32768:8:1$DEei6TDRJPOTgIoj$8d6a3e07e3ea1aa61c6c36a598fad723a6c0f170f97c450d5c85fa2e735984bdc7be6d942349bd35c67009b0073a9ea0fad85e78d3cf581acb7aa874dfcbe4da
INSERT INTO `login` (`user_name`, `password`, `type`) VALUES
('admin', 'scrypt:32768:8:1$DEei6TDRJPOTgIoj$8d6a3e07e3ea1aa61c6c36a598fad723a6c0f170f97c450d5c85fa2e735984bdc7be6d942349bd35c67009b0073a9ea0fad85e78d3cf581acb7aa874dfcbe4da', 'admin');
