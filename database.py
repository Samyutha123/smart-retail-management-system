
import os
import mysql.connector
from dotenv import load_dotenv
from pathlib import Path

# Load .env from the same folder as database.py
env_path = Path(__file__).with_name(".env")
load_dotenv(dotenv_path=env_path)

def get_db_connection():

    connection = mysql.connector.connect(
        host=os.getenv("DB_HOST"),
        user=os.getenv("DB_USER"),
        password=os.getenv("DB_PASSWORD"),
        database=os.getenv("DB_NAME"),
        port=int(os.getenv("DB_PORT", "3306"))
    )

    return connection


if __name__ == "__main__":

    try:
        print("MySQL Host:", os.getenv("DB_HOST"))
        print("Database:", os.getenv("DB_NAME"))

        connection = get_db_connection()

        if connection.is_connected():
            print("MySQL Database Connected Successfully!")

        cursor = connection.cursor()
        cursor.execute("SELECT DATABASE()")

        print("Connected Database:", cursor.fetchone()[0])

        cursor.close()
        connection.close()

    except mysql.connector.Error as error:
        print("Database Connection Failed!")
        print("Error:", error)

    except (TypeError, ValueError) as error:
        print("Configuration Error:", error)
