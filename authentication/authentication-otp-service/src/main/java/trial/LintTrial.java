package trial;

import java.util.List;

/** Deliberately wrong, to prove that the lint gate fails. */
public class LintTrial {
	public boolean isEmptyMarker(String value) {
		return value == "";
	}
}
