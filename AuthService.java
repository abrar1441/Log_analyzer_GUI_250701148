import java.io.*;
import java.util.*;

class AuthService {

    private final String fileName = "users.txt";

    public boolean register(String username, String password, String answer) {

        if (username.contains(",") || password.contains(",")
                || answer.contains(",")) {
            System.out.println("Commas are not allowed.");
            return false;
        }

        if (findUser(username) != null) {
            System.out.println("Username already exists!");
            return false;
        }

        try (FileWriter fw = new FileWriter(fileName, true)) {
            fw.write(username + "," + password + "," + answer + "\n");
            System.out.println("Registration successful!");
            return true;
        } catch (IOException e) {
            System.out.println("Registration error: " + e.getMessage());
            return false;
        }
    }

    public boolean login(String username, String password) {

        User user = findUser(username);

        if (user != null && user.password.equals(password)) {
            System.out.println("Login successful!");
            return true;
        }

        System.out.println("Invalid username or password.");
        return false;
    }

    public void forgotPassword(String username, String answer) {

        List<User> users = readUsers();
        boolean found = false;

        for (User user : users) {

            if (user.username.equals(username)
                    && user.recoveryAnswer.equalsIgnoreCase(answer)) {

                Scanner sc = new Scanner(System.in);

                System.out.print("Enter new password: ");
                String newPassword = sc.nextLine();

                if (newPassword.isBlank() || newPassword.contains(",")) {
                    System.out.println("Invalid password.");
                    return;
                }

                user.password = newPassword;
                found = true;
                break;
            }
        }

        if (!found) {
            System.out.println("Incorrect username or recovery answer.");
            return;
        }

        saveUsers(users);
        System.out.println("Password reset successful!");
    }

    private User findUser(String username) {

        for (User user : readUsers()) {
            if (user.username.equals(username)) {
                return user;
            }
        }

        return null;
    }

    private List<User> readUsers() {

        List<User> users = new ArrayList<>();
        File file = new File(fileName);

        if (!file.exists()) {
            return users;
        }

        try (BufferedReader br = new BufferedReader(new FileReader(file))) {

            String line;

            while ((line = br.readLine()) != null) {

                String[] data = line.split(",", -1);

                if (data.length == 3) {
                    users.add(new User(data[0], data[1], data[2]));
                }
            }

        } catch (IOException e) {
            System.out.println("Could not read users.");
        }

        return users;
    }

    private void saveUsers(List<User> users) {

        try (FileWriter fw = new FileWriter(fileName)) {

            for (User user : users) {
                fw.write(user.username + "," + user.password
                        + "," + user.recoveryAnswer + "\n");
            }

        } catch (IOException e) {
            System.out.println("Could not save users.");
        }
    }

    // GUI-friendly password reset (does not read from the console)
    public boolean resetPassword(String username, String answer, String newPassword) {
        if (newPassword == null || newPassword.isBlank() || newPassword.contains(",")) {
            return false;
        }

        List<User> users = readUsers();
        boolean found = false;

        for (User user : users) {
            if (user.username.equals(username)
                    && user.recoveryAnswer.equalsIgnoreCase(answer)) {
                user.password = newPassword;
                found = true;
                break;
            }
        }

        if (found) {
            saveUsers(users);
        }
        return found;
    }

}
