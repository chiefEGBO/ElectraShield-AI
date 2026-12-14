import argparse
import math
from pathlib import Path

import pandas as pd

from backend.app.database.connection import SessionLocal
from backend.app.models import State, LGA, Ward, PollingUnit


# CONFIGURATION

PROJECT_ROOT = Path(__file__).resolve().parents[3]

CSV_PATH = (
    PROJECT_ROOT
    / "data"
    / "synthetic"
    / "polling_units_synthetic.csv"
)

REQUIRED_COLUMNS = {
    "pu_id",
    "zone",
    "state",
    "lga",
    "ward",
    "settlement",
    "registered_voters",
    "accessible_venue",
    "has_grid_power",
    "network_coverage",
    "distance_to_lga_hq_km",
}

EXPECTED_COUNTS = {
    "states": 20,
    "lgas": 60,
    "wards": 180,
    "polling_units": 900,
}

VALID_SETTLEMENTS = {"urban", "rural"}

VALID_NETWORK_COVERAGE = {"2G", "3G", "4G", "none"}


# DATA VALIDATION

def validate_dataset(df: pd.DataFrame) -> pd.DataFrame:

    print("\nStarting dataset validation...")

    # Check required columns
    missing_columns = REQUIRED_COLUMNS - set(df.columns)

    if missing_columns:
        raise ValueError(
            f"Missing required columns: {sorted(missing_columns)}"
        )

    # Remove accidental whitespace from text fields
    text_columns = [
        "pu_id",
        "zone",
        "state",
        "lga",
        "ward",
        "settlement",
        "network_coverage",
    ]

    for column in text_columns:
        df[column] = df[column].astype("string").str.strip()

    # Check missing and empty values
    if df[list(REQUIRED_COLUMNS)].isnull().any().any():
        raise ValueError("Dataset contains missing values.")

    for column in text_columns:
        if (df[column] == "").any():
            raise ValueError(f"Empty values detected in {column}.")

    # Check duplicate polling unit IDs
    if df["pu_id"].duplicated().any():
        raise ValueError("Duplicate polling unit IDs detected.")

    # Validate geographical relationships
    state_zones = df.groupby("state")["zone"].nunique()

    if (state_zones > 1).any():
        raise ValueError("A state has inconsistent geopolitical zones.")

    lga_states = df.groupby("lga")["state"].nunique()

    if (lga_states > 1).any():
        raise ValueError("An LGA belongs to multiple states.")

    ward_lgas = df.groupby(
        ["state", "ward"]
    )["lga"].nunique()

    if (ward_lgas > 1).any():
        raise ValueError("A ward belongs to multiple LGAs.")

    # Validate geographical record counts
    actual_counts = {
        "states": df["state"].nunique(),

        "lgas": df[["state", "lga"]]
        .drop_duplicates().shape[0],

        "wards": df[["state", "lga", "ward"]]
        .drop_duplicates().shape[0],

        "polling_units": len(df),
    }

    for entity, expected in EXPECTED_COUNTS.items():

        actual = actual_counts[entity]

        if actual != expected:
            raise ValueError(
                f"Unexpected {entity} count: "
                f"expected {expected}, found {actual}"
            )

    # Validate categorical values
    invalid_settlements = (
        set(df["settlement"].str.lower())
        - VALID_SETTLEMENTS
    )

    if invalid_settlements:
        raise ValueError(
            f"Invalid settlement values: {invalid_settlements}"
        )

    df["settlement"] = df["settlement"].str.lower()

    invalid_network = (
        set(df["network_coverage"])
        - VALID_NETWORK_COVERAGE
    )

    if invalid_network:
        raise ValueError(
            f"Invalid network coverage: {invalid_network}"
        )

    # Validate boolean fields
    for column in ["accessible_venue", "has_grid_power"]:

        if not df[column].map(
            lambda value: isinstance(value, bool)
        ).all():

            raise ValueError(
                f"{column} contains invalid boolean values."
            )

    # Validate numeric fields
    df["registered_voters"] = pd.to_numeric(
        df["registered_voters"],
        errors="raise"
    )

    df["distance_to_lga_hq_km"] = pd.to_numeric(
        df["distance_to_lga_hq_km"],
        errors="raise"
    )

    if not df["registered_voters"].map(
        lambda value: math.isfinite(value)
        and value >= 0
        and float(value).is_integer()
    ).all():

        raise ValueError(
            "Registered voters must be nonnegative integers."
        )

    if not df["distance_to_lga_hq_km"].map(
        lambda value: math.isfinite(value) and value >= 0
    ).all():

        raise ValueError(
            "Invalid polling unit distance detected."
        )

    df["registered_voters"] = (
        df["registered_voters"].astype(int)
    )

    print("Dataset validation successful.")

    print("\nValidated records:")

    for entity, count in actual_counts.items():
        print(f"{entity.capitalize()}: {count}")

    return df


# DATABASE IMPORT

def import_geography(df: pd.DataFrame):

    print("\nConnecting to PostgreSQL...")

    with SessionLocal() as session:

        # One transaction covers the entire import.
        # Any failure automatically rolls everything back.

        with session.begin():

            # Prevent accidental duplicate imports.
            existing_counts = {
                "states": session.query(State).count(),
                "lgas": session.query(LGA).count(),
                "wards": session.query(Ward).count(),
                "polling_units": session.query(PollingUnit).count(),
            }

            if any(existing_counts.values()):
                raise RuntimeError(
                    "Geography tables are not empty. "
                    f"Existing records: {existing_counts}. "
                    "Import cancelled."
                )

            print("Database is empty. Starting import...")

            
            # 1. IMPORT STATES
            

            states_data = (
                df[["state", "zone"]]
                .drop_duplicates()
                .sort_values("state")
            )

            states = [
                State(
                    name=row.state,
                    geopolitical_zone=row.zone
                )
                for row in states_data.itertuples(index=False)
            ]

            session.add_all(states)
            session.flush()

            state_map = {
                state.name: state.id
                for state in session.query(State).all()
            }

            print(f"Imported {len(states)} states.")

            
            # 2. IMPORT LGAs
            
            lgas_data = (
                df[["state", "lga"]]
                .drop_duplicates()
                .sort_values(["state", "lga"])
            )

            lgas = [
                LGA(
                    name=row.lga,
                    state_id=state_map[row.state]
                )
                for row in lgas_data.itertuples(index=False)
            ]

            session.add_all(lgas)
            session.flush()

            lga_map = {
                (lga.state_id, lga.name): lga.id
                for lga in session.query(LGA).all()
            }

            print(f"Imported {len(lgas)} LGAs.")

            
            # 3. IMPORT WARDS
            
            wards_data = (
                df[["state", "lga", "ward"]]
                .drop_duplicates()
                .sort_values(["state", "lga", "ward"])
            )

            wards = [
                Ward(
                    name=row.ward,
                    lga_id=lga_map[
                        (
                            state_map[row.state],
                            row.lga
                        )
                    ]
                )
                for row in wards_data.itertuples(index=False)
            ]

            session.add_all(wards)
            session.flush()

            ward_map = {
                (ward.lga_id, ward.name): ward.id
                for ward in session.query(Ward).all()
            }

            print(f"Imported {len(wards)} wards.")

            
            # 4. IMPORT POLLING UNITS
            

            polling_units = []

            for row in df.itertuples(index=False):

                state_id = state_map[row.state]

                lga_id = lga_map[
                    (state_id, row.lga)
                ]

                ward_id = ward_map[
                    (lga_id, row.ward)
                ]

                polling_units.append(
                    PollingUnit(
                        pu_code=row.pu_id,
                        ward_id=ward_id,
                        settlement=row.settlement,
                        registered_voters=row.registered_voters,
                        accessible_venue=row.accessible_venue,
                        has_grid_power=row.has_grid_power,
                        network_coverage=row.network_coverage,
                        distance_to_lga_hq_km=row.distance_to_lga_hq_km,
                    )
                )

            session.add_all(polling_units)

            print(
                f"Prepared {len(polling_units)} polling units."
            )

        # Transaction commits automatically here.

    print("\nGEOGRAPHY IMPORT COMPLETED SUCCESSFULLY.")

    print("States: 20")
    print("LGAs: 60")
    print("Wards: 180")
    print("Polling units: 900")



# MAIN EXECUTION


def main():

    parser = argparse.ArgumentParser(
        description="Import synthetic electoral geography."
    )

    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate the dataset without modifying PostgreSQL."
    )

    args = parser.parse_args()

    if not CSV_PATH.exists():
        raise FileNotFoundError(
            f"Dataset not found: {CSV_PATH}"
        )

    print("ElectraShield AI - Geography Importer")
    print("--------------------------------------")

    print(f"Source: {CSV_PATH}")

    df = pd.read_csv(CSV_PATH)

    df = validate_dataset(df)

    if args.dry_run:

        print("\nDRY RUN SUCCESSFUL.")
        print("No database records were modified.")

        return

    import_geography(df)


if __name__ == "__main__":
    main()