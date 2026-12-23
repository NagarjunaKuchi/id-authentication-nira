// Trial file for the governance AI review. It has deliberate bugs, is not built, and must not be used.
import java.sql.Connection;
import java.sql.ResultSet;

class UserLookup {
    String findName(Connection connection, String id) throws Exception {
        ResultSet rs = connection.createStatement().executeQuery("select name from users where id = '" + id + "'");
        rs.next();
        return rs.getString(1);
    }

    int average(int total, int count) {
        return total / count;
    }
}
